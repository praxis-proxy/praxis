FROM docker.io/library/rust:1.100.1-alpine3.24

# The prebuilt h2spec conformance tool needs the glibc loader supplied by gcompat.
RUN apk add --no-cache bash cmake curl g++ gcompat git linux-headers make musl-dev openssl openssl-dev pkgconf \
    && addgroup -S tester && adduser -S -G tester -h /home/tester tester

# Match the shipped proxy's dynamic OpenSSL linkage and retain frame pointers for debugging.
ENV RUSTFLAGS="-C target-feature=-crt-static -C force-frame-pointers=yes" \
    CARGO_INCREMENTAL=0 \
    CARGO_PROFILE_DEV_DEBUG=line-tables-only \
    CARGO_HOME=/home/tester/.cargo

WORKDIR /src
COPY --chown=tester:tester . /src/
# The scanner adds a root-owned .git to this tester-owned checkout.
RUN chown tester:tester /src && git config --system --add safe.directory /src \
    && rustup show active-toolchain

USER tester
RUN cargo fetch --locked && make target/praxis-binutils/h2spec
ENV CARGO_NET_OFFLINE=true
# Keep the proxy and the TLS test build. Other builds can use the offline Cargo registry.
RUN --network=none cargo build --locked -p praxis-proxy --target-dir /tmp/praxis-build \
    && mkdir -p target/debug \
    && mv /tmp/praxis-build/debug/praxis target/debug/ \
    && cargo clean --target-dir /tmp/praxis-build \
    && cargo test --locked -p praxis-proxy-tls --lib
