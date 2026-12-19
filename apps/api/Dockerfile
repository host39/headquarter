# syntax=docker/dockerfile:1.21@sha256:27f9262d43452075f3c410287a2c43f5ef1bf7ec2bb06e8c9eeb1b8d453087bc
# Build from the repository root. See docs/deployment-container.md.

FROM rust:1.100.1-alpine@sha256:68c96a48cf7f805dc474b7f73379b03b79753d9894bf35d2fbdfa5c59b06e8b0 AS build
RUN apk add --no-cache build-base ca-certificates
WORKDIR /app

COPY .cargo/config.toml .cargo/config.toml
COPY Cargo.toml Cargo.lock ./
COPY apps/api/ apps/api/
# Workspace members; Cargo needs their manifests, the image never carries the agent or the MCP
# server.
COPY apps/agent/ apps/agent/
COPY apps/agent-android/Cargo.toml apps/agent-android/Cargo.toml
COPY apps/agent-android/src/ apps/agent-android/src/
COPY apps/mcp/ apps/mcp/
COPY packages/ packages/
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/app/target \
    target="$(rustc -vV | sed -n 's/^host: //p')" \
    && RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --locked \
        --target "$target" -p headquarter-api --bin server \
    && cp "target/$target/release/server" /server \
    && readelf -l -d /server > /server.elf \
    && ! grep -Eq 'INTERP|NEEDED' /server.elf \
    && mkdir -m 0700 /data

FROM scratch
COPY --from=build --chmod=0555 /server /server
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
# The device listener key lives here (DEVICE_KEY_FILE); mount a named volume to keep it.
COPY --from=build --chown=10001:10001 /data /data

USER 10001:10001
ENV HOST=0.0.0.0 PORT=3000 DEVICE_KEY_FILE=/data/device-key.der
VOLUME ["/data"]
# 3000: administration API behind the reverse proxy. 3443: device listener (mutual TLS, never
# terminated by a proxy).
EXPOSE 3000 3443
ENTRYPOINT ["/server"]
