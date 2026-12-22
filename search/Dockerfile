# The service as an image. From the repository's root:
#   docker build -f search/Dockerfile -t zerg-search .
# The version is the one in rust-toolchain.toml. That file itself stays out:
# it would have the toolchains of all release targets fetched.
FROM docker.io/library/rust:1.97.0-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock LICENSE ./
COPY installer installer
COPY stack stack
COPY search search
RUN cargo build --release --locked -p zerg-search

FROM docker.io/library/debian:bookworm-slim
COPY --from=build /src/target/release/zerg-search /usr/local/bin/zerg-search
# Without the public certificate authorities it does not start.
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY LICENSE /usr/share/doc/zerg-search/
COPY search/data/opencc/LICENSE /usr/share/doc/zerg-search/LICENSE.opencc
# Any user will do: it writes nothing but short-lived files in /tmp.
USER 65532:65532
EXPOSE 7710
HEALTHCHECK --start-period=120s CMD ["zerg-search", "health", "--config", "/etc/zerg-search/config.yaml"]
ENTRYPOINT ["zerg-search"]
CMD ["serve", "--config", "/etc/zerg-search/config.yaml"]
