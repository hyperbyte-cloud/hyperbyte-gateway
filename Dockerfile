FROM rust:1.99-bookworm AS build
RUN apt-get update \
    && apt-get install -y --no-install-recommends pkg-config libssl-dev cmake \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY hyperbyte-gateway ./hyperbyte-gateway
RUN cargo build --release --bin hyperbyte-gateway

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libssl3 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/hyperbyte-gateway /usr/local/bin/hyperbyte-gateway
EXPOSE 80 443 10254
ENTRYPOINT ["/usr/local/bin/hyperbyte-gateway"]
CMD ["--http-port=80", "--https-port=443", "--healthz-port=10254"]
