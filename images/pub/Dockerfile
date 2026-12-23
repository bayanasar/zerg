# SPDX-License-Identifier: BSD-3-Clause
#
# One image with all that a home's pub runs: the gateway, the household's log,
# setup, the program beside the files, the library's bridge, the follower, what
# answers for the home's names, and the two pages. It is built from the root of this
# repository: images/pub/README.md says how.
#
# Each source is a stage of its own, so that `--build-context NAME=DIR` can
# put a tree of yours in the place of the published one.

FROM scratch AS kuri-link
ADD https://github.com/kuriyen/kuri-link.git#9517410e688ea594f163595fd232c14f96c3abfa /

FROM scratch AS kuri-dot
ADD https://github.com/kuriyen/kuri-dot.git#1c5c0d4b81fefbb448c59d3c4f633d9a4378c89c /

FROM scratch AS kuri-pub
ADD https://github.com/kuriyen/kuri-pub.git#db1c3ac8d285edcc5660ffbecf824ea360c8d8ff /

FROM scratch AS kuri-app
ADD https://github.com/kuriyen/kuri-app.git#3256bb7b06027bf474dea2b16278cf03d2329b16 /

# Programs for musl, which are static: nothing of the image they end up in is
# theirs to depend on.
FROM docker.io/library/rust:1.97.0-alpine3.22 AS rust
RUN apk add --no-cache musl-dev git
# The sources' rust-toolchain.toml name what only a developer needs besides.
ENV RUSTUP_TOOLCHAIN=1.97.0 \
    CARGO_PROFILE_RELEASE_STRIP=symbols \
    CARGO_TARGET_DIR=/target \
    CARGO_NET_GIT_FETCH_WITH_CLI=true
# How many things are compiled at once; as many as there are processors if
# nothing is said.
ARG JOBS=default

FROM rust AS gateway
COPY --from=kuri-link / /src
WORKDIR /src
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    cargo build --release --locked --jobs "$JOBS" -p kuri-link-gateway \
    && install -D -t /out /target/release/kuri-link-gateway

FROM rust AS dot
COPY --from=kuri-dot / /src
WORKDIR /src
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    cargo build --release --locked --jobs "$JOBS" -p kuri-dot \
    && install -D -t /out /target/release/kuri-dot

FROM rust AS pub
COPY --from=kuri-pub / /src
WORKDIR /src
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    cargo build --release --locked --jobs "$JOBS" \
        -p kuri-pub-setup -p kuri-pub-files -p kuri-pub-follow -p kuri-pub-library \
    && install -D -t /out /target/release/kuri-pub-setup \
        /target/release/kuri-pub-files /target/release/kuri-pub-follow \
        /target/release/kuri-pub-library

# The program beside the files once more, for a file server of its own: the
# processor of a NAS is seldom this machine's. Zig is the C compiler and the
# linker here, since it has musl for each of them.
FROM rust AS file-server
RUN apk add --no-cache zig \
    && cargo install --locked cargo-zigbuild@0.25.0 \
    && rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl \
        armv7-unknown-linux-musleabihf
COPY --from=kuri-pub / /src
WORKDIR /src
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    for target in x86_64-unknown-linux-musl aarch64-unknown-linux-musl \
        armv7-unknown-linux-musleabihf; do \
        cargo zigbuild --release --locked --jobs "$JOBS" --target "$target" -p kuri-pub-files \
        && install -D -t "/out/${target%%-*}" "/target/$target/release/kuri-pub-files" \
        || exit 1; \
    done

FROM rust AS names
COPY . /src
WORKDIR /src
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    cargo build --release --locked --jobs "$JOBS" -p zerg-names \
    && install -D -t /out /target/release/zerg-names

# The two pages, at /app and /setup.
FROM docker.io/library/debian:13 AS pages
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates clang curl git unzip xz-utils
COPY --from=kuri-app / /src
WORKDIR /src
ENV RUSTUP_HOME=/rust CARGO_HOME=/rust CARGO_TARGET_DIR=/target \
    PATH=/flutter/bin:/rust/bin:/usr/local/bin:/usr/bin:/bin
RUN curl --proto '=https' --tlsv1.2 -fsSL https://sh.rustup.rs \
        | sh -s -- -y --profile minimal --default-toolchain 1.97.0 \
            --target wasm32-unknown-unknown --no-modify-path \
    && git clone --quiet --depth 1 --branch 3.47.2 \
        https://github.com/flutter/flutter.git /flutter \
    && flutter --disable-analytics
ENV RUSTUP_TOOLCHAIN=1.97.0
ARG JOBS=default
# The glue has to be written by the wasm-bindgen that the lock file names.
RUN version=$(grep -A1 '^name = "wasm-bindgen"$' Cargo.lock | sed -n 's/^version = "\(.*\)"$/\1/p') \
    && cargo install --locked --jobs "$JOBS" --root /rust wasm-bindgen-cli --version "$version" \
    && app/build.sh --jobs "$JOBS" \
    && setup/build.sh --jobs "$JOBS" \
    && mkdir /out && cp -r app/build/web /out/app && cp -r setup/build/web /out/setup

FROM scratch AS pages-out
COPY --from=pages /out/ /

# With the source of the page for every day, which a home can change, and the
# name of this version of it: the page's own, and a digest of the two, since
# a version is never published again with anything else.
FROM docker.io/library/alpine:3.22 AS versioned
COPY --from=pages-out / /pages/
COPY --from=kuri-app / /pages/source/
RUN chmod -R a+rX /pages \
    && cd /pages \
    && named=$(sed -n 's/^version: *\([^ +]*\).*/\1/p' source/app/pubspec.yaml) \
    && test -n "$named" \
    && held=$(find app source \( -type f -o -type l \) -print0 | sort -z \
        | xargs -0 sh -c 'stat -c "%a %n" "$@"; sha256sum "$@"' sh \
        | sha256sum | cut -c1-12) \
    && printf '%s-%s\n' "$named" "$held" > version

FROM docker.io/library/alpine:3.22 AS image
# The household's databases are copied with it while they are in use.
RUN apk add --no-cache sqlite
COPY --from=gateway /out/ /usr/local/bin/
COPY --from=dot /out/ /usr/local/bin/
COPY --from=pub /out/ /usr/local/bin/
COPY --from=names /out/ /usr/local/bin/
COPY --from=versioned /pages/ /pages/
# `zerg` takes these out for a home whose files are on a NAS; nothing here
# runs them.
COPY --from=file-server /out/ /file-server/
# Nobody of the machine's; an install says who runs each container.
USER 10001:10001
