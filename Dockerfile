# syntax=docker/dockerfile:1

# ==============================================================================
# Stage 1: Build React + TypeScript + Tailwind SPA (frontend/dist)
# ==============================================================================
FROM node:26-alpine AS frontend-builder

WORKDIR /app/frontend

COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci

COPY frontend/ ./
RUN npm run build

# ==============================================================================
# Stage 2: Build standalone Rust binary (embedding frontend/dist via rust-embed)
# ==============================================================================
FROM rust:bookworm AS rust-builder

ARG CARGO_FEATURES=""

# Records the packages used inside the program, so that scanners can see them.
RUN cargo install cargo-auditable --version 0.7.8 --locked

WORKDIR /app

COPY Cargo.toml Cargo.lock* ./
COPY crates/ ./crates/
COPY --from=frontend-builder /app/frontend/dist ./frontend/dist

RUN if [ -n "$CARGO_FEATURES" ]; then \
        cargo auditable build --locked --release -p gantry-server --features "$CARGO_FEATURES" --bin gantry; \
    else \
        cargo auditable build --locked --release -p gantry-server --bin gantry; \
    fi \
    && strip /app/target/release/gantry \
    && mkdir -p /gantry-data/filestore /gantry-data/connectors \
    && chown -R 65532:65532 /gantry-data

# ==============================================================================
# Stage 3: Zero-shell Distroless non-root runtime image (minimal CVE surface)
# ==============================================================================
FROM gcr.io/distroless/cc-debian13:nonroot AS runtime

LABEL org.opencontainers.image.title="Gantry" \
      org.opencontainers.image.description="Automated file triage, Zero-Trust CDR sanitization, and malware analysis pipeline in a single Rust binary" \
      org.opencontainers.image.url="https://github.com/yumaitau/gantry" \
      org.opencontainers.image.source="https://github.com/yumaitau/gantry" \
      org.opencontainers.image.documentation="https://github.com/yumaitau/gantry#readme" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=rust-builder --chown=65532:65532 /gantry-data /data
COPY --from=rust-builder /app/target/release/gantry /usr/local/bin/gantry
COPY models/ocr /usr/share/gantry/ocr
COPY LICENSE NOTICE /usr/share/gantry/

ENV GANTRY_BIND=0.0.0.0:8080 \
    GANTRY_DATA_DIR=/data \
    GANTRY_CDR_SANDBOX=true \
    GANTRY_OCR_MODELS=/usr/share/gantry/ocr \
    RUST_LOG=info,gantry=info

USER 65532:65532
WORKDIR /data

VOLUME ["/data"]
EXPOSE 8080 1344 2525

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/gantry", "--healthcheck", "http://127.0.0.1:8080/readyz"]

ENTRYPOINT ["/usr/local/bin/gantry"]
