# syntax=docker/dockerfile:1
#
# The gateway (secmail) and the demo analyzer (mock-analyzer).
#
# The toolchain and both base images are pinned by digest and the crates by
# rust/Cargo.lock, so the same commit gives the same two binaries. The Debian
# packages of the final stage are not pinned: a build takes the security
# updates of the day. To move to newer base images, change tag and digest
# together (docker buildx imagetools inspect <image>:<tag> prints the digest).
# CI builds and tests with the Rust version named here.
FROM rust:1.97.0-slim-trixie@sha256:686a437ead83701e8f871e66e838c3ec55f46b5fc235b025756396ac823bdc51 AS build
WORKDIR /src/rust
# The dependencies first, against empty crates: they are built again only when
# Cargo.toml or Cargo.lock change. (aws-lc-sys needs the C compiler that the
# rust image has, nothing else.)
COPY rust/Cargo.toml rust/Cargo.lock ./
RUN mkdir -p src/bin && touch src/lib.rs \
 && echo 'fn main() {}' | tee src/main.rs > src/bin/mock-analyzer.rs \
 && cargo build --release --locked --bins \
 && rm -r src
COPY rust/src src
COPY rust/migrations migrations
# (touch: cargo goes by the time, and COPY keeps that of the checkout.)
RUN touch src/lib.rs src/main.rs src/bin/mock-analyzer.rs \
 && cargo build --release --locked --offline --bins \
 && install -D -t /out target/release/secmail target/release/mock-analyzer

# glibc (Debian), not musl (Alpine):
#  - it is what the tests run on: aws-lc-rs, the address space limits (RLIMIT_AS)
#    of the DLP parser processes and the external tools included;
#  - musl's allocator has one lock for all threads, and SMTP, TLS and DLP
#    allocate from many;
#  - Alpine's 7-Zip cannot open RAR at all. Debian's reads it with 7zip-rar
#    (non-free: unRAR licence, free to use and to redistribute).
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
# What outbound DLP runs: Tesseract (OCR, Korean and English), libheif
# (HEIC/AVIF, with the decoders it loads as plugins), poppler (JBIG2/JPEG 2000
# scans, restricted PDFs; poppler-data has the Korean character maps) and 7-Zip
# (7z, RAR, xz, Zstandard).
RUN sed -i 's/^Components: main$/Components: main non-free/' /etc/apt/sources.list.d/debian.sources \
 && apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates tzdata \
      tesseract-ocr tesseract-ocr-kor tesseract-ocr-eng \
      libheif-examples libheif-plugin-libde265 libheif-plugin-dav1d \
      poppler-utils poppler-data 7zip 7zip-rar \
 && rm -rf /var/lib/apt/lists/* /var/cache/debconf/*-old /var/log/apt /var/log/dpkg.log \
 && groupadd --gid 65532 nonroot \
 && useradd --uid 65532 --gid 65532 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin nonroot
COPY --from=build /out/ /usr/local/bin/
USER nonroot
EXPOSE 2525 8080 8081
ENTRYPOINT ["/usr/local/bin/secmail"]
CMD ["-config", "/etc/secmail/config.yaml"]
