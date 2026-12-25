#!/bin/sh
# Native Soulshale entrypoint. Supervisor proxies :25565 -> server :25566,
# save-on-idle quiesce (90s), checkpoint envelope, Railway serverless sleep.
set -eu
mkdir -p /data/plugins/wasm

# Strictly-WASM user plugins: the WASM layer itself is a native plugin
# (plugins/wasm/libsoulshale_wasm.so, id "wasm") and is trusted
# infrastructure; everything a user adds must be a .wasm component.
# Enforced by hash pins via environment, which overrides soulshale.toml
# on the volume, so volume config cannot undo it:
# - plugins.pins lists ONLY the layer library. Any other native plugin
#   package is skipped and named in the log; a tampered layer .so fails.
# - plugins.openbukkit.pins is a dummy hash: no Paper/Spigot jar matches,
#   the Java layer never starts, auto-setup off so it is never downloaded.
# - wasm auto-setup/auto-update off: layer is baked into the image and
#   re-seeded below so its hash always matches the pin.
export SOULSHALE_PLUGINS__PINS="wasm=9802a317a80e1ce23b707975e0b57c05c24929424cc9e807c0902fdde4e90b67"
export SOULSHALE_PLUGINS__OPENBUKKIT__PINS="none=0000000000000000000000000000000000000000000000000000000000000000"
export SOULSHALE_PLUGINS__OPENBUKKIT__AUTO_SETUP=false
export SOULSHALE_PLUGINS__WASM__AUTO_SETUP=false
export SOULSHALE_PLUGINS__WASM__AUTO_UPDATE=false
# Re-seed pinned layer files every boot (preserves .wasm plugins,
# permissions.toml, plugin data alongside them).
tar -xzf /app/wasm-0.1.3-x86_64-unknown-linux-gnu.tar.gz -C /data/plugins \
  wasm/plugin.toml wasm/libsoulshale_wasm.so wasm/LICENSE wasm/NOTICE

# First-boot seeding (offline mode, no Mojang account needed to join).
[ -f /data/eula.txt ] || printf 'eula=true\n' > /data/eula.txt
if [ ! -f /data/server.properties ]; then
  cat > /data/server.properties <<'PROPS'
online-mode=false
server-port=25566
motd=Soulshale native (strictly-WASM plugins)
max-players=20
pause-when-empty-seconds=60
gamemode=survival
force-gamemode=true
PROPS
fi
# Seed lmoik op level 4 (offline UUID) only on first boot.
# Preserve operators added or removed in-game across container restarts.
if [ ! -f /data/ops.json ]; then
  cat > /data/ops.json <<'OPS'
[{"uuid":"a2400532-9c6b-3a52-bd64-a424df1d9a93","name":"lmoik","level":4,"bypassesPlayerLimit":true}]
OPS
fi
for kv in "server-port=25566" "online-mode=false"; do
  k=${kv%%=*}
  if grep -q "^$k=" /data/server.properties; then
    sed -i "s/^$k=.*/$kv/" /data/server.properties
  else
    echo "$kv" >> /data/server.properties
  fi
done
# Seed vanilla jar cache so first start extracts offline (no download).
VANILLA_SHA1=20079a472e74225dc17f924ae69eb7710b372f58
if [ ! -f "/data/cache/vanilla/$VANILLA_SHA1/.complete" ] && \
   [ ! -f "/data/cache/vanilla/server-$VANILLA_SHA1.jar" ]; then
  mkdir -p /data/cache/vanilla
  cp /app/vanilla-server.jar "/data/cache/vanilla/server-$VANILLA_SHA1.jar.tmp"
  mv "/data/cache/vanilla/server-$VANILLA_SHA1.jar.tmp" \
     "/data/cache/vanilla/server-$VANILLA_SHA1.jar"
  echo "Seeded vanilla server jar into /data/cache/vanilla"
fi

export SOULSHALE_DATA_DIR=/data
export SOULSHALE_PUBLIC_PORT=25565
export SOULSHALE_GUEST_PORT=25566
export SOULSHALE_GUEST_CMD="/app/soulshale-gnu run --dir /data"
# Supervisor hashes this for envelope validation; native binary so a
# version swap invalidates stale checkpoint envelopes.
export SOULSHALE_WASM_PATH=/app/soulshale-gnu

# Dynamic WASM plugin upload API sidecar. Auth is Keycloak JWT only
# (no shared bearer token); issuer/audience overridable by Railway
# variables, defaults point at the dedicated Keycloak `soulshale` realm.
export PLUGIN_API_OIDC_ISSUER="${PLUGIN_API_OIDC_ISSUER:-https://keycloak-production-295b.up.railway.app/realms/soulshale}"
export PLUGIN_API_OIDC_AUDIENCE="${PLUGIN_API_OIDC_AUDIENCE:-soulshale-plugin-api}"
python3 /app/plugin_api.py &
exec python3 /app/supervisor.py
