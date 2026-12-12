# The Rust contender in containers (study §1.4): two images, as for the code
# (§2.4). Build from the repository root, like the study's other images:
#
#   docker build -f comparison/rust-axum/Dockerfile --target standard-doc -t sluice-rust-axum:standard-doc .
#   docker build -f comparison/rust-axum/Dockerfile --target optimised-opt -t sluice-rust-axum:optimised-opt .
#
# dataloader-doc is the documentation's image running the variant "with" a
# DataLoader (CMP-28).
#
# standard-doc is Docker's guide for Rust: the server built in the Rust
# Alpine image with the guide's build packages and its caches mounted, run
# from Alpine as a user with no rights. optimised-opt is the `optimised`
# profile's build in the Debian Rust image, on a distroless image with the C
# runtime and nothing else. The server has no way to make a certificate at
# startup without one more crate, so the images carry one for a local run,
# made when they are built and named by STUDY_TLS_CERT and STUDY_TLS_KEY; a
# campaign names its own. The bases are pinned by digest.
FROM alpine:3@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS cert
RUN apk add --no-cache openssl && mkdir /cert && \
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
      -subj /CN=study-contender -addext subjectAltName=DNS:localhost,IP:127.0.0.1 \
      -keyout /cert/key.pem -out /cert/cert.pem && chmod 644 /cert/key.pem /cert/cert.pem

FROM rust:1-alpine@sha256:2cccd8b212b37dad15a555589c1b6787da4ab913fe24d8a9b2d99d3498869409 AS build
RUN apk add --no-cache clang lld musl-dev git
WORKDIR /app
COPY comparison/rust-axum/ ./
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/app/target \
    cargo build --locked --release && cp target/release/server target/release/dataloader /

FROM alpine:3@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS standard-doc
RUN adduser --disabled-password --gecos "" --home /nonexistent --shell /sbin/nologin --no-create-home --uid 10001 appuser
COPY --from=build /server /usr/local/bin/server
COPY --from=cert /cert /cert
ENV STUDY_LISTEN=0.0.0.0:8443 STUDY_TLS_CERT=/cert/cert.pem STUDY_TLS_KEY=/cert/key.pem
USER appuser
EXPOSE 8443
CMD ["/usr/local/bin/server"]

FROM standard-doc AS dataloader-doc
COPY --from=build /dataloader /usr/local/bin/dataloader
CMD ["/usr/local/bin/dataloader"]

FROM rust:1-slim@sha256:cc9edbcadf2c27013a642b1d1bb7504e26b1142d6b5ebe58f64cf2eb2bc128ae AS build-opt
WORKDIR /app
COPY comparison/rust-axum/ ./
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/app/target \
    cargo build --locked --profile optimised && cp target/optimised/server /server-opt

FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd AS optimised-opt
COPY --from=build-opt /server-opt /server
COPY --from=cert /cert /cert
ENV STUDY_LISTEN=0.0.0.0:8443 STUDY_TLS_CERT=/cert/cert.pem STUDY_TLS_KEY=/cert/key.pem
EXPOSE 8443
CMD ["/server"]
