#!/usr/bin/env python3
"""Dynamic WASM plugin upload API for native Soulshale (option 2 draft).

Single-file, stdlib-only sidecar. Lets the operator add/update/remove
WASM plugins on the volume without redeploying the container. Strictly
WASM: only component-model binaries are accepted (magic + component
version header), never native .so / Bukkit jars / core modules; the
server-side SHA pins from the entrypoint remain the second line.

Auth: bearer token from PLUGIN_API_TOKEN (required; API refuses to
start without it), constant-time compare, never logged.

Env:
  PLUGIN_API_TOKEN       required bearer token
  PLUGIN_API_PORT        default 8080
  PLUGIN_API_MAX_BYTES   default 33554432 (32 MiB)
  SOULSHALE_DATA_DIR     default /data (plugins at <data>/plugins/wasm)
  SOULSHALE_CONTROL_SOCK supervisor control socket, default
                         /tmp/soulshale-control.sock; used to send
                         `wasm reload/enable/disable/grant` console
                         commands for hot reload. If unreachable (server
                         asleep), uploads still land on the volume and
                         load on next boot; response says so.

Endpoints (all but /health need Authorization: Bearer <token>):
  GET    /health
  GET    /plugins                  list installed + sha256 + grants
  POST   /plugins?name=<id>        upload new (409 if exists)
  PUT    /plugins/<id>             create-or-replace (backup previous)
  DELETE /plugins/<id>             remove (backup kept)
  POST   /plugins/<id>/enable|disable|reload
  POST   /plugins/<id>/grant       JSON {"capability": "..."} explicit
                                   grant via console; never auto-grant
Upload body is the raw .wasm bytes.
"""
import hashlib
import hmac
import json
import os
import re
import socket
import sys
import tempfile
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
CAP_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,127}$")
# Component-model binary: \0asm + version 0x0d00 + layer 0x0001.
# Core modules are \0asm 01 00 00 00 and are rejected: the layer hosts
# components, and a core module is not a valid plugin here.
COMPONENT_HEADER = b"\x00asm\x0d\x00\x01\x00"

TOKEN = os.environ.get("PLUGIN_API_TOKEN", "")
PORT = int(os.environ.get("PLUGIN_API_PORT", "8080"))
MAX_BYTES = int(os.environ.get("PLUGIN_API_MAX_BYTES", str(32 * 1024 * 1024)))
DATA_DIR = os.environ.get("SOULSHALE_DATA_DIR", "/data")
CONTROL_SOCK = os.environ.get("SOULSHALE_CONTROL_SOCK",
                              "/tmp/soulshale-control.sock")
WASM_DIR = os.path.join(DATA_DIR, "plugins", "wasm")
BACKUP_DIR = os.path.join(WASM_DIR, ".backups")
REGISTRY = os.path.join(WASM_DIR, ".api-registry.json")


def log(msg):
    print(f"[plugin-api] {msg}", flush=True)


def console(line):
    """Send one allowlisted console command via supervisor socket.

    Returns True if the supervisor accepted it (server awake), False if
    unreachable (asleep/down) — caller reports deferred load.
    """
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(5)
            s.connect(CONTROL_SOCK)
            s.sendall((line + "\n").encode())
            reply = s.recv(4096).decode(errors="replace").strip()
            return reply.startswith("ok")
    except OSError:
        return False


def registry():
    try:
        with open(REGISTRY) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_registry(reg):
    fd, tmp = tempfile.mkstemp(dir=WASM_DIR, prefix=".registry-")
    with os.fdopen(fd, "w") as f:
        json.dump(reg, f, indent=1, sort_keys=True)
    os.replace(tmp, REGISTRY)


def grants():
    """Parse [grants] from permissions.toml without a TOML dependency
    beyond stdlib tomllib (py3.11+)."""
    path = os.path.join(WASM_DIR, "permissions.toml")
    try:
        import tomllib
        with open(path, "rb") as f:
            return tomllib.load(f).get("grants", {})
    except Exception:
        return {}


def plugin_path(name):
    return os.path.join(WASM_DIR, name + ".wasm")


def backup(name):
    src = plugin_path(name)
    if not os.path.exists(src):
        return None
    os.makedirs(BACKUP_DIR, exist_ok=True)
    dst = os.path.join(BACKUP_DIR, f"{name}.{int(time.time())}.wasm")
    with open(src, "rb") as a, open(dst, "wb") as b:
        b.write(a.read())
    return dst


def install(name, data):
    """Atomic install: tmp file in same dir + os.replace."""
    os.makedirs(WASM_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=WASM_DIR, prefix=f".{name}-",
                               suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, plugin_path(name))
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # no headers/tokens in logs
        log(f"{self.command} {urlparse(self.path).path} -> "
            f"{getattr(self, '_status', '-')}")

    def reply(self, status, obj):
        body = json.dumps(obj).encode()
        self._status = status
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def authed(self):
        header = self.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return False
        return hmac.compare_digest(header[7:], TOKEN)

    def read_body(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return None, (400, {"error": "empty body"})
        if length > MAX_BYTES:
            return None, (413, {"error": f"exceeds {MAX_BYTES} bytes"})
        data = self.rfile.read(length)
        if len(data) != length:
            return None, (400, {"error": "truncated body"})
        return data, None

    def validate_wasm(self, data):
        if not data.startswith(COMPONENT_HEADER):
            return "not a WASM component (bad magic/version); " \
                   "native libraries, jars and core modules are refused"
        return None

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/health":
            return self.reply(200, {"ok": True})
        if not self.authed():
            return self.reply(401, {"error": "unauthorized"})
        if path == "/plugins":
            reg, gr = registry(), grants()
            out = []
            if os.path.isdir(WASM_DIR):
                for fn in sorted(os.listdir(WASM_DIR)):
                    if not fn.endswith(".wasm"):
                        continue
                    name = fn[:-5]
                    p = os.path.join(WASM_DIR, fn)
                    with open(p, "rb") as f:
                        digest = hashlib.sha256(f.read()).hexdigest()
                    out.append({
                        "name": name, "sha256": digest,
                        "size": os.path.getsize(p),
                        "grants": gr.get(name, []),
                        "uploaded_at": reg.get(name, {}).get("uploaded_at"),
                    })
            return self.reply(200, {"plugins": out})
        return self.reply(404, {"error": "not found"})

    def upload(self, name, must_be_new):
        if not NAME_RE.match(name or ""):
            return self.reply(400, {"error": "bad plugin name"})
        if must_be_new and os.path.exists(plugin_path(name)):
            return self.reply(409, {"error": "exists; PUT to update"})
        data, err = self.read_body()
        if err:
            return self.reply(*err)
        problem = self.validate_wasm(data)
        if problem:
            return self.reply(422, {"error": problem})
        digest = hashlib.sha256(data).hexdigest()
        backed = backup(name)
        install(name, data)
        reg = registry()
        reg[name] = {"sha256": digest, "size": len(data),
                     "uploaded_at": int(time.time())}
        save_registry(reg)
        # Hot reload: layer rescans plugins/wasm on `wasm reload <id>`
        # (new file) / reloads changed file. If server asleep, the file
        # is on the volume and loads at next boot.
        live = console(f"wasm reload {name}")
        return self.reply(201 if must_be_new else 200, {
            "name": name, "sha256": digest, "size": len(data),
            "backup": os.path.basename(backed) if backed else None,
            "hot_reload": "sent" if live else "deferred (server asleep)",
        })

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if not self.authed():
            return self.reply(401, {"error": "unauthorized"})
        if path == "/plugins":
            name = (parse_qs(parsed.query).get("name") or [""])[0]
            return self.upload(name, must_be_new=True)
        m = re.match(r"^/plugins/([^/]+)/(enable|disable|reload|grant)$",
                     path)
        if m:
            name, action = m.groups()
            if not NAME_RE.match(name):
                return self.reply(400, {"error": "bad plugin name"})
            if action == "grant":
                data, err = self.read_body()
                if err:
                    return self.reply(*err)
                try:
                    cap = json.loads(data)["capability"]
                except (ValueError, KeyError, TypeError):
                    return self.reply(400, {"error":
                                            'want {"capability": "..."}'})
                if not CAP_RE.match(cap or ""):
                    return self.reply(400, {"error": "bad capability"})
                live = console(f"wasm grant {name} {cap}")
                if not live:
                    return self.reply(503, {"error":
                                            "server asleep; grant needs "
                                            "the live console"})
                return self.reply(200, {"name": name, "granted": cap,
                                        "note": "explicit grant sent; "
                                                "check log / GET /plugins"})
            live = console(f"wasm {action} {name}")
            if not live:
                return self.reply(503, {"error": "server asleep"})
            return self.reply(200, {"name": name, "action": action,
                                    "sent": True})
        return self.reply(404, {"error": "not found"})

    def do_PUT(self):
        if not self.authed():
            return self.reply(401, {"error": "unauthorized"})
        m = re.match(r"^/plugins/([^/]+)$", urlparse(self.path).path)
        if not m:
            return self.reply(404, {"error": "not found"})
        return self.upload(m.group(1), must_be_new=False)

    def do_DELETE(self):
        if not self.authed():
            return self.reply(401, {"error": "unauthorized"})
        m = re.match(r"^/plugins/([^/]+)$", urlparse(self.path).path)
        if not m or not NAME_RE.match(m.group(1)):
            return self.reply(400, {"error": "bad plugin name"})
        name = m.group(1)
        if not os.path.exists(plugin_path(name)):
            return self.reply(404, {"error": "no such plugin"})
        backed = backup(name)
        os.unlink(plugin_path(name))
        reg = registry()
        reg.pop(name, None)
        save_registry(reg)
        live = console(f"wasm reload {name}")
        return self.reply(200, {
            "name": name, "deleted": True,
            "backup": os.path.basename(backed) if backed else None,
            "hot_reload": "sent" if live else "deferred (server asleep)",
        })


def main():
    if not TOKEN:
        sys.exit("PLUGIN_API_TOKEN is required; refusing unauthenticated API")
    os.makedirs(WASM_DIR, exist_ok=True)
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    log(f"listening :{PORT}, wasm dir {WASM_DIR}, cap {MAX_BYTES}B")
    server.serve_forever()


if __name__ == "__main__":
    main()
