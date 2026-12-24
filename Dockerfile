# Native Soulshale with strictly-WASM user plugins + dynamic plugin upload API.
# All upstream artifacts are downloaded at image build and checksum-verified;
# nothing binary is committed to this repo.
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl xz-utils python3 \
 && rm -rf /var/lib/apt/lists/*

# Upstream native release, pinned (beta.38 / MC 26.4.1, protocol 779).
# Tarball holds soulshale (musl, cannot load plugins) + soulshale-gnu
# (loads the native WASM layer). Bake both so first start downloads nothing.
ARG SOULSHALE_VERSION=0.1.0-beta.38
ARG SOULSHALE_MC=26.4.1
ARG SOULSHALE_TARBALL_SHA256=0f9517e9c919277fe177cb9c827bcd769df057a594187472b9ca4107d33244ee
RUN mkdir -p /app /data \
 && curl -fsSL -o /tmp/soulshale.tar.xz \
   "https://github.com/hthoene/soulshale/releases/download/v${SOULSHALE_VERSION}+mc${SOULSHALE_MC}/soulshale-${SOULSHALE_VERSION}-mc${SOULSHALE_MC}-linux-x86_64.tar.xz" \
 && echo "${SOULSHALE_TARBALL_SHA256}  /tmp/soulshale.tar.xz" | sha256sum -c - \
 && tar -xJf /tmp/soulshale.tar.xz -C /app && rm /tmp/soulshale.tar.xz \
 && mv "/app/soulshale-${SOULSHALE_VERSION}-mc${SOULSHALE_MC}-linux-x86_64" /app/soulshale \
 && mv "/app/soulshale-${SOULSHALE_VERSION}-mc${SOULSHALE_MC}-linux-x86_64-gnu" /app/soulshale-gnu \
 && chmod +x /app/soulshale /app/soulshale-gnu && ls -lh /app

# Vanilla server jar (MC 26.4.1, pinned SHA-1) baked host-side so first
# start extracts offline. Fetched from Mojang at build, not redistributed.
ARG VANILLA_SHA1=20079a472e74225dc17f924ae69eb7710b372f58
RUN curl -fsSL -o /app/vanilla-server.jar \
   "https://piston-data.mojang.com/v1/objects/$VANILLA_SHA1/server.jar" \
 && echo "$VANILLA_SHA1  /app/vanilla-server.jar" | sha1sum -c -

# WASM plugin layer (0.1.3 is what beta.38 pins), checksum-verified.
# entrypoint.sh pins this layer's library hash as the ONLY native plugin
# allowed to load; upgrade tarball + pin together.
ARG WASM_LAYER_VERSION=0.1.3
ARG WASM_LAYER_TARBALL_SHA256=50bd6b4470beb52199cab22aaf88be9e5708cf360874fc2653b7c929cdc7f857
RUN curl -fsSL -o "/app/wasm-${WASM_LAYER_VERSION}-x86_64-unknown-linux-gnu.tar.gz" \
   "https://github.com/hthoene/soulshale-wasm/releases/download/v${WASM_LAYER_VERSION}/wasm-${WASM_LAYER_VERSION}-x86_64-unknown-linux-gnu.tar.gz" \
 && echo "${WASM_LAYER_TARBALL_SHA256}  /app/wasm-${WASM_LAYER_VERSION}-x86_64-unknown-linux-gnu.tar.gz" | sha256sum -c -

COPY supervisor.py /app/supervisor.py
COPY plugin_api.py /app/plugin_api.py
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
# 25565 Minecraft (supervisor), 8080 plugin API (set PLUGIN_API_TOKEN)
EXPOSE 25565 8080
ENTRYPOINT ["/entrypoint.sh"]
