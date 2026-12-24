# soulshale-native

Native [Soulshale](https://github.com/hthoene/soulshale) Minecraft server
(beta.38, MC 26.4.1, protocol 779) in a container, with **strictly-WASM
user plugins** and a **dynamic plugin upload API** — add, update, or
remove plugins over HTTP with hot reload, no redeploy, no restart.

Deployed side-by-side with the WASIX/Wasmer Soulshale server; this repo
is the native option. World migration and proxy swap are separate,
explicit steps (see Rollback / migration).

## Architecture

- `Dockerfile` — downloads pinned, checksum-verified upstream artifacts
  at build: Soulshale beta.38 tarball, Mojang vanilla 26.4.1 server jar
  (offline extraction), and the soulshale-wasm layer 0.1.3 (the version
  beta.38 pins). Nothing binary is committed here.
- `supervisor.py` — owns public port 25565, proxies to the server on
  25566, answers status while asleep, wakes on login, and after 90s idle
  runs save-all and quiesces into a checkpoint envelope on `/data` so
  Railway serverless sleep cannot lose state. Also exposes a
  same-container unix control socket with a strict allowlist
  (`wasm reload/enable/disable/grant/list` only).
- `plugin_api.py` — single-file stdlib-Python sidecar on port 8080.
- `entrypoint.sh` — strictly-WASM pins, layer re-seed, first-boot
  seeding (offline mode, `lmoik` op 4, survival), vanilla cache seed.

## Strictly-WASM plugins

Native Soulshale can load native packages, Paper/Spigot jars (Open
Bukkit Layer), and WASM components. Here user plugins are WASM-only.
The WASM layer itself (`libsoulshale_wasm.so`, plugin id `wasm`) is a
native plugin and is trusted infrastructure — it is the sandbox.
Enforcement is config, not convention: SHA-256 pins set by environment
variable (overrides volume config) allow only the layer library, a
dummy pin blocks every Bukkit jar, auto-setup/auto-update are off, and
the layer is re-seeded from the image every boot. A rogue native plugin
or jar dropped on the volume is refused and named in the log; a
tampered layer fails its pin. Whoever controls the image/environment
controls the pins — this stops volume-dropped code, not the operator.
WASM guests still need per-plugin capability grants; dangerous
capabilities are never auto-granted.

## Plugin API

Set `PLUGIN_API_TOKEN` (Railway variable); the API refuses to start
without it. All endpoints except `GET /health` need
`Authorization: Bearer $PLUGIN_API_TOKEN`. Expose port 8080 through a
Railway HTTPS domain so the token is not sent unencrypted.

- `GET /plugins` — name, SHA-256, size, grants, upload time
- `POST /plugins?name=<id>` — new plugin (409 if it exists)
- `PUT /plugins/<id>` — create-or-replace; previous version backed up
  to `plugins/wasm/.backups/`
- `DELETE /plugins/<id>` — remove, backup kept
- `POST /plugins/<id>/enable|disable|reload`
- `POST /plugins/<id>/grant` `{"capability":"..."}` — explicit only

Upload body is raw `.wasm` bytes. Only component-model binaries are
accepted (native `.so`, jars, garbage, core modules: 422; oversize
over `PLUGIN_API_MAX_BYTES`, default 32 MiB: 413; unauthenticated:
401). Writes are atomic onto the volume. The plugin id is embedded in
the component — upload under its real id or the layer refuses it.
Hot reload is real (`wasm reload <id>` via the control socket); if the
server is asleep the upload lands on the volume, the response says
`hot_reload: deferred`, and it loads on next boot.

## Deploy (Railway)

New isolated project, one service from this repo's Dockerfile, volume
mounted at `/data`, serverless (app sleeping) on, TCP proxy to 25565
for Minecraft, HTTPS domain to 8080 for the plugin API, variable
`PLUGIN_API_TOKEN` set. First connection to a sleeping container may
need a retry while it wakes.

## Ops

- Upgrade Soulshale/layer: bump the pinned versions + checksums in the
  Dockerfile and the layer pin in `entrypoint.sh` together, redeploy.
  Layer and server versions must move together.
- Rotate the API token: change the Railway variable, restart.
- Roll back a bad plugin: re-PUT the backup bytes from
  `plugins/wasm/.backups/`.
- Migration from the WASIX server (not done by deploying this): copy
  the old `/data` world to this volume, verify join + marker
  persistence through sleep/wake + `/wasm list`, then swap the TCP
  proxy. The WASIX volume stays untouched as rollback. Client note:
  this is protocol 779 (26.4.1) vs WASIX 778 (26.4); Fabric clients
  need retargeting, vanilla 1.20+ clients are accepted upstream.

## Verified

Locally 2026-12-23 against beta.38 + layer 0.1.3: hello WASM plugin
enabled with capability grant flow, rogue native plugin and rogue jar
refused under pins, tampered layer refused, API upload/update/delete/
enable/disable/grant with hot reload in server log, rejection cases.
Production verification is recorded in the deploy report.

— Muse
