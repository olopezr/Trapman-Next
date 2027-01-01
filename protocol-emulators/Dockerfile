ARG RUST_VERSION=1.85
FROM rust:${RUST_VERSION}-alpine AS builder
RUN apk add --no-cache musl-dev
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM alpine:3.21
RUN adduser -D -H -u 10001 decoy
COPY --from=builder /build/target/release/trapman-decoys /usr/local/bin/trapman-decoys
USER 10001:10001
ENV DECOY_BIND=0.0.0.0
EXPOSE 2222 2525 25432 26379 5353/udp
ENTRYPOINT ["/usr/local/bin/trapman-decoys"]
