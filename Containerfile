# Builds a fully static koffer binary and ships it in an otherwise empty image.
# Works with `podman build` and `docker build -f Containerfile`.
FROM docker.io/library/rust:1-alpine AS build
RUN apk add --no-cache musl-dev perl make linux-headers
WORKDIR /src
COPY Cargo.toml Cargo.lock rustfmt.toml LICENSE NOTICE ./
COPY src src
COPY web web
COPY assets assets
RUN cargo build --release --locked \
 && mkdir -p /out/data \
 && cp target/release/koffer /out/koffer \
 && /out/koffer --version

FROM scratch
LABEL org.opencontainers.image.title="Koffer" \
      org.opencontainers.image.description="Secure, open-source file lockers" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /src/LICENSE /src/NOTICE /licenses/
COPY --from=build /out/koffer /koffer
# The data directory is the only path that needs to be writable.
COPY --from=build --chown=65532:65532 /out/data /data
USER 65532:65532
ENV KOFFER_DATA_DIR=/data \
    KOFFER_LISTEN=0.0.0.0:8080
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s CMD ["/koffer", "healthcheck"]
ENTRYPOINT ["/koffer"]
CMD ["serve"]
