#!/usr/bin/env python3
"""Cooperative checkpoint supervisor for Soulshale WASIX on Railway.

Why this exists: Soulshale's native sleep mode (performance.sleep) hands the
listening socket to a small listener across exec -- Unix only. The WASIX
guest cannot do that (sleep_handover is Unsupported off-Unix), and Wasmer
exposes no linear-memory snapshot of a running WASIX guest. So the snapshot
is cooperative and logical, per notes/memory-snapshot-design.md (Astra):
the world on the volume is authoritative, the checkpoint envelope is a
disposable cache/marker, and anything corrupt or stale cold-loads.

Shape:
  client -> supervisor :25565 -> guest (wasmer/Soulshale) :25566
  idle (no login conns for SOULSHALE_SNAPSHOT_IDLE_SECS):
      capture status JSON, console `save-all flush`, console `stop`,
      wait for guest exit, write checkpoint envelope atomically to
      <data>/snapshot/checkpoint.json, then asleep: answer status pings
      from the cached JSON, hold login handshakes, restart the guest,
      proxy the held connection. No outbound traffic while asleep, so
      Railway Serverless can sleep the whole container (scale to 0);
      the next TCP connection wakes it and lands here.
  wake: validate envelope (digest, artifact hash, world generation);
      mismatch -> log cold-load fallback, discard envelope, boot anyway.

Env:
  SOULSHALE_DATA_DIR            default /data
  SOULSHALE_PUBLIC_PORT         default 25565
  SOULSHALE_GUEST_PORT          default 25566
  SOULSHALE_SNAPSHOT_IDLE_SECS  default 90 (0 disables quiesce)
  SOULSHALE_GUEST_CMD           default wasmer run ... (shell-split)
  SOULSHALE_WASM_PATH           default /app/soulshale-wasix.wasm (hashed)
"""
import hashlib
import json
import os
import re
import select
import shlex
import signal
import socket
import subprocess
import sys
import threading
import time

ENVELOPE_VERSION = 1
MAGIC = "soulshale-checkpoint"
PAYLOAD_KIND = "CooperativeWorldV1"
DEFAULT_STATUS = {
    "version": {"name": "26.4", "protocol": 767},
    "players": {"max": 20, "online": 0},
    "description": {"text": "Soulshale WASIX offline (asleep, join to wake)"},
}


def log(msg):
    print(f"[supervisor] {msg}", flush=True)


# ---------- Minecraft protocol helpers (handshake/status only) ----------

def read_varint(buf, pos):
    result = 0
    for i in range(5):
        if pos >= len(buf):
            raise ValueError("truncated varint")
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << (7 * i)
        if not b & 0x80:
            return result, pos
    raise ValueError("varint too long")


def write_varint(n):
    out = bytearray()
    n &= 0xFFFFFFFF
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def parse_handshake(packet):
    """packet = full framed packet bytes. Returns next_state (1 status,
    2 login, 3 transfer) or None if not a handshake."""
    try:
        length, pos = read_varint(packet, 0)
        if length != len(packet) - pos:
            return None
        pid, pos = read_varint(packet, pos)
        if pid != 0:
            return None
        _protocol, pos = read_varint(packet, pos)
        addr_len, pos = read_varint(packet, pos)
        pos += addr_len + 2  # address + port
        next_state, pos = read_varint(packet, pos)
        return next_state
    except (ValueError, IndexError):
        return None


def status_response(status_json):
    body = write_varint(0) + write_varint(len(status_json)) + status_json
    return write_varint(len(body)) + body


_conn_buffers = {}


def read_packet(conn, timeout=10.0):
    """Read one framed packet; returns bytes or b'' on EOF/timeout.
    Leftover pipelined bytes are kept per-connection (clients send
    handshake+status-request together)."""
    conn.settimeout(timeout)
    buf = _conn_buffers.pop(id(conn), b"")
    try:
        while True:
            try:
                length, pos = read_varint(buf, 0)
            except ValueError:
                chunk = conn.recv(4096)
                if not chunk:
                    return b""
                buf += chunk
                continue
            if len(buf) - pos >= length:
                _conn_buffers[id(conn)] = buf[pos + length:]
                return buf[: pos + length]
            chunk = conn.recv(4096)
            if not chunk:
                return b""
            buf += chunk
    except (socket.timeout, ConnectionError, OSError):
        return b""


# ---------- checkpoint envelope ----------

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def envelope_digest(env):
    payload = {k: v for k, v in env.items() if k != "digest"}
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True).encode()).hexdigest()


def write_envelope(path, env):
    env = dict(env)
    env["digest"] = envelope_digest(env)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(env, f, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)  # atomic publish
    try:
        dfd = os.open(os.path.dirname(path), os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass  # dir-sync unsupported: envelope is advisory, world is authority
    return env


def validate_envelope(env, artifact_sha256):
    """Returns (ok, reason). Cold-load on any mismatch, never partial."""
    if not isinstance(env, dict):
        return False, "not an object"
    if env.get("magic") != MAGIC or env.get("payload_kind") != PAYLOAD_KIND:
        return False, "magic/payload_kind mismatch"
    if env.get("version") != ENVELOPE_VERSION:
        return False, f"version {env.get('version')} != {ENVELOPE_VERSION}"
    if env.get("digest") != envelope_digest(env):
        return False, "digest mismatch (corrupt)"
    if artifact_sha256 and env.get("artifact_sha256") not in (None, artifact_sha256):
        return False, "artifact changed since checkpoint (deploy)"
    if not env.get("clean_shutdown"):
        return False, "guest did not shut down cleanly"
    return True, "ok"


def load_envelope(path, artifact_sha256):
    """Returns (env_or_None, reason)."""
    try:
        with open(path) as f:
            env = json.load(f)
    except FileNotFoundError:
        return None, "no checkpoint"
    except (json.JSONDecodeError, OSError) as e:
        return None, f"unreadable checkpoint: {e}"
    ok, reason = validate_envelope(env, artifact_sha256)
    return (env, "ok") if ok else (None, reason)


# ---------- supervisor ----------

class Supervisor:
    def __init__(self, data_dir, public_port, guest_port, idle_secs,
                 guest_cmd, wasm_path):
        self.data_dir = data_dir
        self.public_port = public_port
        self.guest_port = guest_port
        self.idle_secs = idle_secs
        self.guest_cmd = guest_cmd
        self.wasm_path = wasm_path
        self.envelope_path = os.path.join(data_dir, "snapshot", "checkpoint.json")
        self.guest = None
        self.state = "cold"  # cold|awake|quiescing|asleep|waking
        self.lock = threading.Lock()
        self.active_logins = 0
        self.last_activity = time.monotonic()
        self.status_json = json.dumps(DEFAULT_STATUS).encode()
        self.generation = 0
        self.guest_ready = False
        self.save_complete = threading.Event()
        self.saved_game = threading.Event()
        self.artifact_sha256 = None
        if wasm_path and os.path.exists(wasm_path):
            self.artifact_sha256 = sha256_file(wasm_path)

    # guest lifecycle -------------------------------------------------
    def rescue_region_tmp(self):
        """Rename orphaned region temp files to their final names.

        Guest bug (fixed in soulshale-wasix-v2): new .vwr region files
        were published with hard_link, which silently never materializes
        under WASIX/Wasmer, so every boot wrote chunks into
        r.<x>.<z>.vwr.<pid>-<n>.tmp and the next boot ignored them.
        If the final name is missing, the newest temp generation is the
        most recent complete copy; publish it before the guest starts.
        """
        import re
        world = os.path.join(self.data_dir, "world")
        # One-time cleanup: first rescue renamed entities/poi temps from
        # mismatched generations, so guest refuses chunks whose terrain
        # generation lacks them ("missing terrain with stored entities").
        # Quarantine those finals; terrain finals stay authoritative.
        marker = os.path.join(self.data_dir, ".entities-poi-quarantined")
        if not os.path.exists(marker):
            for root, _dirs, files in os.walk(world):
                if os.path.basename(root) in ("entities", "poi"):
                    for name in files:
                        if name.endswith(".vwr"):
                            qdir = os.path.join(root, "quarantine-mismatched")
                            os.makedirs(qdir, exist_ok=True)
                            os.rename(os.path.join(root, name),
                                      os.path.join(qdir, name))
                            log(f"quarantined mismatched {root}/{name}")
            open(marker, "w").write("done\n")
        pattern = re.compile(r"^(r\.-?\d+\.-?\d+\.vwr)\.\d+-\d+\.tmp$")
        for root, _dirs, files in os.walk(world):
            by_final = {}
            for name in files:
                m = pattern.match(name)
                if m:
                    by_final.setdefault(m.group(1), []).append(name)
            for final, tmps in by_final.items():
                target = os.path.join(root, final)
                if os.path.exists(target):
                    continue
                newest = max(tmps, key=lambda n: os.stat(
                    os.path.join(root, n)).st_mtime)
                try:
                    os.rename(os.path.join(root, newest), target)
                    log(f"rescued region file {final} from {newest}")
                except OSError as e:
                    log(f"region rescue failed for {final}: {e}")

    def start_guest(self):
        with self.lock:
            if self.guest and self.guest.poll() is None:
                return
            env, reason = load_envelope(self.envelope_path, self.artifact_sha256)
            if env:
                self.generation = env.get("generation", 0)
                if env.get("status_json"):
                    self.status_json = env["status_json"].encode()
                log(f"checkpoint restore: generation={self.generation} "
                    f"saved_at={env.get('saved_at')} (world on volume is "
                    f"authoritative; envelope is the clean-shutdown marker)")
            else:
                log(f"cold load: {reason}")
            # Astra P0: durably mark dirty/running BEFORE guest can mutate
            # the world, so a crash this run cannot leave a stale clean
            # checkpoint eligible next boot.
            write_envelope(self.envelope_path, {
                "magic": MAGIC, "payload_kind": PAYLOAD_KIND,
                "version": ENVELOPE_VERSION,
                "checkpoint_id": f"run-{int(time.time())}",
                "generation": self.generation,
                "saved_at": int(time.time()), "clean_shutdown": False,
                "artifact_sha256": self.artifact_sha256,
                "level_dat_sha256": None, "status_json": None,
            })
            self.rescue_region_tmp()
            log(f"starting guest: {' '.join(self.guest_cmd)}")
            self.save_complete.clear()
            self.guest = subprocess.Popen(
                self.guest_cmd, stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            threading.Thread(target=self._pump_guest_log, daemon=True).start()
            self.state = "awake"
            self.guest_ready = False
            self.last_activity = time.monotonic()
        threading.Thread(target=self._mark_ready, daemon=True).start()

    def _mark_ready(self):
        # Idle timer starts when guest actually accepts, not at spawn:
        # cold boot (world gen) can exceed the idle window.
        if self.wait_guest_port(timeout=600):
            self.guest_ready = True
            self.last_activity = time.monotonic()
            log("guest ready; idle timer started")

    def _pump_guest_log(self):
        # Tee guest log; watch for the save barrier. WASIX guest saves all
        # dimensions on `stop` then hangs in thread teardown (observed
        # 2026-12-19: "All dimensions are saved", process alive 120s+),
        # so clean = save barrier seen, teardown may be forced.
        try:
            for raw in self.guest.stdout:
                line = raw.decode(errors="replace").rstrip()
                print(line, flush=True)
                if "All dimensions are saved" in line:
                    self.save_complete.set()
                if "Saved the game" in line:
                    self.saved_game.set()
        except (ValueError, OSError):
            pass

    def guest_alive(self):
        return self.guest is not None and self.guest.poll() is None

    def wait_guest_port(self, timeout=180.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if not self.guest_alive():
                return False
            try:
                with socket.create_connection(
                        ("127.0.0.1", self.guest_port), timeout=2):
                    return True
            except OSError:
                time.sleep(0.25)
        return False

    def console(self, line):
        if self.guest_alive() and self.guest.stdin:
            try:
                self.guest.stdin.write((line + "\n").encode())
                self.guest.stdin.flush()
            except (BrokenPipeError, OSError):
                pass

    # Console commands the plugin API sidecar may send. Strict allowlist:
    # wasm plugin management only, never arbitrary console (no op/stop).
    CONTROL_RE = re.compile(
        r"^wasm (reload|enable|disable) [a-z0-9][a-z0-9_-]{0,63}$"
        r"|^wasm grant [a-z0-9][a-z0-9_-]{0,63} [a-z0-9][a-z0-9_.-]{0,127}$"
        r"|^wasm (list|reload)$")

    def control_server(self):
        """Unix-socket control channel for the plugin API sidecar.

        Same-container only (filesystem socket, mode 600). Replies
        'ok' if the guest is awake and the command was written to its
        console, 'asleep'/'refused' otherwise.
        """
        path = os.environ.get("SOULSHALE_CONTROL_SOCK",
                              "/tmp/soulshale-control.sock")
        try:
            os.unlink(path)
        except OSError:
            pass
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(path)
        os.chmod(path, 0o600)
        srv.listen(8)
        log(f"control socket {path}")
        while True:
            conn, _ = srv.accept()
            with conn:
                try:
                    line = conn.recv(512).decode(errors="replace").strip()
                    if not self.CONTROL_RE.match(line):
                        conn.sendall(b"refused\n")
                    elif not self.guest_alive():
                        conn.sendall(b"asleep\n")
                    else:
                        self.console(line)
                        self.last_activity = time.monotonic()
                        conn.sendall(b"ok\n")
                except OSError:
                    pass

    def capture_status(self):
        """Status-ping the guest; cache JSON for asleep answers."""
        try:
            with socket.create_connection(
                    ("127.0.0.1", self.guest_port), timeout=5) as c:
                hs_body = (write_varint(0) + write_varint(767)
                           + write_varint(9) + b"localhost"
                           + self.guest_port.to_bytes(2, "big")
                           + write_varint(1))
                c.sendall(write_varint(len(hs_body)) + hs_body)
                c.sendall(write_varint(1) + write_varint(0))  # status req
                pkt = read_packet(c, timeout=5)
                length, pos = read_varint(pkt, 0)
                _pid, pos = read_varint(pkt, pos)
                slen, pos = read_varint(pkt, pos)
                self.status_json = pkt[pos:pos + slen]
                log(f"cached status JSON ({slen}B) for asleep answers")
        except Exception as e:  # keep previous/default status
            log(f"status capture failed, keeping cached: {e}")

    def log_world_files(self):
        world = os.path.join(self.data_dir, "world")
        rows = []
        for root, _dirs, files in os.walk(world):
            for name in files:
                path = os.path.join(root, name)
                try:
                    st = os.stat(path)
                except OSError:
                    continue
                rows.append((st.st_mtime, st.st_size,
                             os.path.relpath(path, self.data_dir)))
        rows.sort(reverse=True)
        for mtime, size, rel in rows:
            if "/region/" in rel:
                log(f"  region {rel} size={size} mtime={int(mtime)}")
        log(f"world files: {len(rows)} total, newest:")
        for mtime, size, rel in rows[:15]:
            log(f"  {rel} size={size} mtime={int(mtime)}")

    def quiesce(self):
        """Idle -> save world -> stop guest -> checkpoint envelope -> asleep."""
        with self.lock:
            if self.state != "awake" or self.active_logins > 0:
                return
            self.state = "quiescing"
        log("idle: quiescing (save-all flush, stop, checkpoint)")
        self.capture_status()
        self.save_complete.clear()  # barrier scoped to this shutdown
        self.saved_game.clear()
        self.console("save-all flush")
        # "Saved the game" acks save-all; "All dimensions are saved" only
        # prints on stop. Waiting for the latter here burned the full 60s
        # and let Railway serverless sleep kill the container mid-save.
        if not self.saved_game.wait(timeout=60):
            log("save-all not acked in 60s; proceeding to stop")
        self.save_complete.clear()
        self.console("stop")
        # Clean requires: save barrier for THIS shutdown, or exit 0.
        # Never terminate an unconfirmed save; forced teardown only
        # after barrier (WASIX teardown hang). Nonzero exit = not clean.
        clean = False
        deadline = time.monotonic() + 180
        while True:
            rc = self.guest.poll()
            if rc is not None:
                clean = self.save_complete.is_set() or rc == 0
                if rc != 0 and not self.save_complete.is_set():
                    clean = False
                break
            if self.save_complete.is_set():
                # World saved; guest may hang in teardown. Give it a
                # grace period, then force.
                try:
                    rc = self.guest.wait(timeout=20)
                    clean = True
                except subprocess.TimeoutExpired:
                    log("save barrier seen, teardown hung, terminating")
                    self.guest.terminate()
                    try:
                        self.guest.wait(timeout=30)
                    except subprocess.TimeoutExpired:
                        self.guest.kill()
                        self.guest.wait()
                    clean = True
                break
            if time.monotonic() > deadline:
                log("save unconfirmed after 180s; NOT terminating guest, "
                    "aborting quiesce (checkpoint will be dirty)")
                clean = False
                break
            time.sleep(0.25)
        if self.guest_alive():
            with self.lock:
                self.state = "awake"
            return
        # Flush host page cache to the Railway volume before checkpointing:
        # guest fsync under WASIX may not reach the volume, and Railway
        # stops the container soon after we go asleep.
        try:
            os.sync()
            log("os.sync() done after guest exit")
        except OSError as e:
            log(f"os.sync() failed: {e}")
        self.log_world_files()
        self.generation += 1
        level = os.path.join(self.data_dir, "world", "level.dat")
        env = {
            "magic": MAGIC, "payload_kind": PAYLOAD_KIND,
            "checkpoint_id": f"gen-{self.generation}-{int(time.time())}",
            "version": ENVELOPE_VERSION,
            "generation": self.generation,
            "saved_at": int(time.time()),
            "clean_shutdown": clean,
            "artifact_sha256": self.artifact_sha256,
            "level_dat_sha256": sha256_file(level) if os.path.exists(level) else None,
            "status_json": self.status_json.decode(errors="replace"),
        }
        try:
            write_envelope(self.envelope_path, env)
        except OSError as e:
            log(f"checkpoint write failed ({e}); cold load next wake")
        with self.lock:
            self.state = "asleep"
        log(f"asleep: checkpoint generation={self.generation} clean={clean} "
            f"at {self.envelope_path}; status pings answered locally, "
            f"login wakes")

    # connection handling ---------------------------------------------
    def proxy(self, client, first_packet):
        upstream = socket.create_connection(
            ("127.0.0.1", self.guest_port), timeout=10)
        upstream.sendall(first_packet)
        leftover = _conn_buffers.pop(id(client), b"")
        if leftover:
            upstream.sendall(leftover)
        client.settimeout(None)
        upstream.settimeout(None)
        sockets = [client, upstream]
        while True:
            readable, _, _ = select.select(sockets, [], [], 60)
            if not readable:
                continue
            for s in readable:
                data = s.recv(65536)
                if not data:
                    upstream.close()
                    return
                (upstream if s is client else client).sendall(data)

    def handle(self, client):
        try:
            packet = read_packet(client)
            if not packet:
                return
            next_state = parse_handshake(packet)
            if next_state == 1 and self.state == "asleep":
                # status ping while asleep: answer locally, do not wake
                req = read_packet(client, timeout=5)
                client.sendall(status_response(self.status_json))
                ping = read_packet(client, timeout=5)
                if ping:
                    client.sendall(ping)  # pong = ping packet echoed
                return
            is_login = next_state in (2, 3)
            if is_login:
                with self.lock:
                    self.active_logins += 1
                    self.last_activity = time.monotonic()
                wake_started = time.monotonic()
                while self.state == "quiescing":
                    time.sleep(0.25)  # admission gate: never proxy to dying guest
                was_asleep = self.state == "asleep"
                if not self.guest_alive():
                    self.start_guest()
                if not self.wait_guest_port():
                    log("guest did not open port; dropping login")
                    with self.lock:
                        self.active_logins -= 1
                    return
                if was_asleep:
                    log(f"wake: login held {time.monotonic()-wake_started:.1f}s "
                        f"until guest port open")
            if not is_login and not self.wait_guest_port(timeout=120):
                log("guest port not open; dropping status")
                return
            try:
                self.proxy(client, packet)
            finally:
                if is_login:
                    with self.lock:
                        self.active_logins -= 1
                        self.last_activity = time.monotonic()
        except (ConnectionError, OSError) as e:
            log(f"connection error: {e}")
        finally:
            try:
                client.close()
            except OSError:
                pass

    def idle_watch(self):
        while True:
            time.sleep(5)
            if (self.idle_secs > 0 and self.state == "awake" and self.guest_ready
                    and self.active_logins == 0 and self.guest_alive()
                    and time.monotonic() - self.last_activity >= self.idle_secs):
                self.quiesce()

    def _sigterm(self, *_args):
        log("SIGTERM: cooperative quiesce then exit")
        if self.guest_alive() and self.state == "awake":
            self.quiesce()
        raise SystemExit(0)

    def run(self):
        try:
            signal.signal(signal.SIGTERM, self._sigterm)
        except ValueError:
            pass  # not main thread (tests)
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("0.0.0.0", self.public_port))
        listener.listen(64)
        self.start_guest()
        threading.Thread(target=self.control_server, daemon=True).start()
        threading.Thread(target=self.idle_watch, daemon=True).start()
        log(f"listening :{self.public_port} -> guest :{self.guest_port}, "
            f"idle quiesce after {self.idle_secs}s")
        while True:
            client, _addr = listener.accept()
            threading.Thread(target=self.handle, args=(client,),
                             daemon=True).start()


def main():
    data_dir = os.environ.get("SOULSHALE_DATA_DIR", "/data")
    guest_cmd = shlex.split(os.environ.get(
        "SOULSHALE_GUEST_CMD",
        "wasmer run --net --volume /data:/server "
        "--env SOULSHALE_DIR=/server /app/soulshale-wasix.wasm"))
    Supervisor(
        data_dir=data_dir,
        public_port=int(os.environ.get("SOULSHALE_PUBLIC_PORT", "25565")),
        guest_port=int(os.environ.get("SOULSHALE_GUEST_PORT", "25566")),
        idle_secs=int(os.environ.get("SOULSHALE_SNAPSHOT_IDLE_SECS", "90")),
        guest_cmd=guest_cmd,
        wasm_path=os.environ.get("SOULSHALE_WASM_PATH",
                                 "/app/soulshale-wasix.wasm"),
    ).run()


if __name__ == "__main__":
    main()
