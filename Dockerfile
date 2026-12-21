FROM rust:1.99-bookworm AS build
# PGO=1 (the default, and what releases use) builds with profile-guided optimisation:
# about a minute of training inside the build, then an optimised rebuild (pgo/build.sh).
# PGO=0 is a plain release build, for quick local images.
ARG PGO=1
RUN apt-get update \
    && apt-get install -y --no-install-recommends pkg-config libssl-dev cmake nginx python3 \
    && rm -rf /var/lib/apt/lists/*
# The PGO trainer's tools: LLVM's profile merger and the oha load generator, from source.
RUN if [ "$PGO" = 1 ]; then \
        rustup component add llvm-tools-preview \
        && cargo install oha --version 1.17.0 --locked --root /usr/local; \
    fi
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY hyperbyte-gateway ./hyperbyte-gateway
COPY pgo ./pgo
RUN if [ "$PGO" = 1 ]; then \
        pgo/build.sh /src/hyperbyte-gateway.bin; \
    else \
        cargo build --release --locked --bin hyperbyte-gateway \
        && cp target/release/hyperbyte-gateway /src/hyperbyte-gateway.bin; \
    fi

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libssl3 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/hyperbyte-gateway.bin /usr/local/bin/hyperbyte-gateway
EXPOSE 80 443 10254
ENTRYPOINT ["/usr/local/bin/hyperbyte-gateway"]
CMD ["--http-port=80", "--https-port=443", "--healthz-port=10254"]
