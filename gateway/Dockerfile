# SPDX-License-Identifier: BSD-3-Clause

# The model gateway's image: one static program and nothing else, run by a
# user without rights. Build it from the repository's root:
#
#   docker build -f gateway/Dockerfile -t zerg-gateway .

# The same Rust as rust-toolchain.toml, which is not copied: it would fetch
# the parts that only development needs.
FROM docker.io/library/rust:1.97.0-alpine3.23 AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p zerg-gateway \
    && cp target/release/zerg-gateway /zerg-gateway

FROM scratch
COPY --from=build /zerg-gateway /zerg-gateway
USER 65532:65532
ENV ZERG_GATEWAY_CONFIG=/config/gateway.yaml ZERG_GATEWAY_LISTEN=0.0.0.0:8080
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=10s --start-period=60s CMD ["/zerg-gateway", "health"]
ENTRYPOINT ["/zerg-gateway"]
CMD ["serve"]
