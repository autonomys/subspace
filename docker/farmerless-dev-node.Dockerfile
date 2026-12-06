# This Dockerfile supports both native building and cross-compilation to x86-64, aarch64 and riscv64
FROM --platform=$BUILDPLATFORM ubuntu:22.04

ARG PROFILE=production
ARG RUSTFLAGS
# Incremental compilation here isn't helpful
ENV CARGO_INCREMENTAL=0
ENV PKG_CONFIG_ALLOW_CROSS=true

ARG BUILDARCH
ARG TARGETARCH

WORKDIR /code

RUN \
    apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates \
        protobuf-compiler \
        curl \
        git \
        llvm \
        clang \
        automake \
        libtool \
        pkg-config \
        make

RUN \
    if [ $BUILDARCH != "arm64" ] && [ $TARGETARCH = "arm64" ]; then \
      DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
          g++-aarch64-linux-gnu \
          gcc-aarch64-linux-gnu \
          libc6-dev-arm64-cross \
    ; fi

RUN \
    if [ $BUILDARCH != "riscv64" ] && [ $TARGETARCH = "riscv64" ]; then \
      DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
          g++-riscv64-linux-gnu \
          gcc-riscv64-linux-gnu \
          libc6-dev-riscv64-cross \
    ; fi

RUN \
    if [ $BUILDARCH != "amd64" ] && [ $TARGETARCH = "amd64" ]; then \
      DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
          g++-x86-64-linux-gnu \
          gcc-x86-64-linux-gnu \
          libc6-dev-amd64-cross \
    ; fi

RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain none

# Up until this line all Rust images in this repo should be the same to share the same layers

COPY . /code

ARG SUBSTRATE_CLI_GIT_COMMIT_HASH
ARG TARGETVARIANT

# TODO: Remove the curve25519-dalek serial backend cfg below once curve25519-dalek 4.x is no longer
# in the dependency graph.
RUN \
    if [ $BUILDARCH != "arm64" ] && [ $TARGETARCH = "arm64" ]; then \
      export RUSTFLAGS="$RUSTFLAGS -C linker=aarch64-linux-gnu-gcc" \
    ; fi && \
    if [ $BUILDARCH != "riscv64" ] && [ $TARGETARCH = "riscv64" ]; then \
      export RUSTFLAGS="$RUSTFLAGS -C linker=riscv64-linux-gnu-gcc" \
    ; fi && \
    if [ $TARGETARCH = "amd64" ] && [ "$RUSTFLAGS" = "" ]; then \
      case "$TARGETVARIANT" in \
        # x86-64-v2 with AES-NI
        "v2") export RUSTFLAGS="-C target-cpu=x86-64-v2" ;; \
        # x86-64-v3 with AES-NI
        "v3") export RUSTFLAGS="-C target-cpu=x86-64-v3 -C target-feature=+aes" ;; \
        # v4 is compiled for Zen 4+
        "v4") export RUSTFLAGS="-C target-cpu=znver4" ;; \
        # Default build is for Skylake
        *) export RUSTFLAGS="-C target-cpu=skylake" ;; \
      esac \
    ; fi && \
    export RUSTFLAGS="$RUSTFLAGS --cfg curve25519_dalek_backend=\"serial\"" && \
    if [ $BUILDARCH != "amd64" ] && [ $TARGETARCH = "amd64" ]; then \
      export RUSTFLAGS="$RUSTFLAGS -C linker=x86_64-linux-gnu-gcc" \
    ; fi && \
    RUSTC_TARGET_ARCH=$(echo $TARGETARCH | sed "s/amd64/x86_64/g" | sed "s/arm64/aarch64/g" | sed "s/riscv64/riscv64gc/g") && \
    /root/.cargo/bin/cargo -Zgitoxide -Zgit build \
        --locked \
        -Z build-std \
        --profile $PROFILE \
        --bin subspace-farmerless-dev-node \
        --target $RUSTC_TARGET_ARCH-unknown-linux-gnu && \
    mv target/$RUSTC_TARGET_ARCH-unknown-linux-gnu/$PROFILE/subspace-farmerless-dev-node subspace-farmerless-dev-node && \
    rm -rf target

FROM ubuntu:22.04

RUN \
    apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates curl && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*

HEALTHCHECK CMD curl -v http://localhost:9944/health

COPY --from=0 /code/subspace-farmerless-dev-node /subspace-farmerless-dev-node

RUN mkdir /var/subspace && chown nobody:nogroup /var/subspace

VOLUME /var/subspace

USER nobody:nogroup

ENTRYPOINT ["/subspace-farmerless-dev-node"]


