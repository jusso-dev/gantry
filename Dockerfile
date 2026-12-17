# syntax=docker/dockerfile:1

# ==============================================================================
# Stage 1: Build React + TypeScript + Tailwind SPA (frontend/dist)
# ==============================================================================
FROM node:22-alpine AS frontend-builder

WORKDIR /app/frontend

COPY frontend/package.json frontend/package-lock.json* ./
RUN if [ -f package-lock.json ]; then npm ci; else npm install; fi

COPY frontend/ ./
RUN npm run build

# ==============================================================================
# Stage 2: Build standalone Rust binary (embedding frontend/dist via rust-embed)
# ==============================================================================
FROM rust:1.86-bookworm AS rust-builder

WORKDIR /app

COPY Cargo.toml Cargo.lock* ./
COPY crates/ ./crates/
COPY --from=frontend-builder /app/frontend/dist ./frontend/dist

RUN cargo build --release --bin gantry \
    && strip /app/target/release/gantry

# ==============================================================================
# Stage 3: Minimal Debian Bookworm runtime image
# ==============================================================================
FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home --home-dir /data --shell /usr/sbin/nologin gantry \
    && mkdir -p /data/filestore \
    && chown -R gantry:gantry /data

COPY --from=rust-builder /app/target/release/gantry /usr/local/bin/gantry

ENV GANTRY_BIND=0.0.0.0:8080 \
    GANTRY_DATA_DIR=/data \
    RUST_LOG=info,gantry=info

USER gantry
WORKDIR /data

VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/api/v4/system/status/ >/dev/null \
     || curl -fsS http://127.0.0.1:8080/ >/dev/null \
     || exit 1

ENTRYPOINT ["/usr/local/bin/gantry"]
