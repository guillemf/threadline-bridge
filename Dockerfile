# syntax=docker/dockerfile:1
FROM rust:1-bookworm AS build
WORKDIR /src

# Dependency layer: build with stub sources so it is cached until a manifest changes.
COPY Cargo.toml Cargo.lock ./
COPY crates/bridge-core/Cargo.toml crates/bridge-core/
COPY crates/bridge-selfhost/Cargo.toml crates/bridge-selfhost/
COPY crates/bridge-protocol-tests/Cargo.toml crates/bridge-protocol-tests/
COPY crates/bridge-tokens/Cargo.toml crates/bridge-tokens/
COPY crates/bridge-cloudflare/Cargo.toml crates/bridge-cloudflare/
COPY crates/bridge-cloudflare-tests/Cargo.toml crates/bridge-cloudflare-tests/
RUN mkdir -p crates/bridge-core/src crates/bridge-selfhost/src crates/bridge-protocol-tests/src crates/bridge-tokens/src \
    crates/bridge-cloudflare/src crates/bridge-cloudflare-tests/src \
 && touch crates/bridge-core/src/lib.rs crates/bridge-protocol-tests/src/lib.rs crates/bridge-tokens/src/lib.rs \
    crates/bridge-cloudflare/src/lib.rs crates/bridge-cloudflare-tests/src/lib.rs crates/bridge-selfhost/src/lib.rs \
 && echo 'fn main() {}' > crates/bridge-selfhost/src/main.rs \
 && cargo build --release --locked -p bridge-selfhost --bins

COPY crates crates
RUN touch crates/*/src/*.rs && cargo build --release --locked -p bridge-selfhost --bins \
 && mkdir /data

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build --chown=nonroot:nonroot /data /data
COPY --from=build /src/target/release/bridge-selfhost /bridge-selfhost
ENV BRIDGE_LISTEN=0.0.0.0:8080 BRIDGE_DB=/data/bridge.db
VOLUME /data
EXPOSE 8080
USER nonroot
ENTRYPOINT ["/bridge-selfhost"]
