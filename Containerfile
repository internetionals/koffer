# Builds a fully static ossfs binary and ships it in an otherwise empty image.
# Works with `podman build` and `docker build -f Containerfile`.
FROM docker.io/library/rust:1-alpine AS build
RUN apk add --no-cache musl-dev perl make linux-headers
WORKDIR /src
COPY Cargo.toml Cargo.lock rustfmt.toml ./
COPY src src
COPY web web
COPY assets assets
RUN cargo build --release --locked \
 && mkdir -p /out/data \
 && cp target/release/ossfs /out/ossfs \
 && /out/ossfs --version

FROM scratch
COPY --from=build /out/ossfs /ossfs
# The data directory is the only path that needs to be writable.
COPY --from=build --chown=65532:65532 /out/data /data
USER 65532:65532
ENV OSSFS_DATA_DIR=/data \
    OSSFS_LISTEN=0.0.0.0:8080
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s CMD ["/ossfs", "healthcheck"]
ENTRYPOINT ["/ossfs"]
CMD ["serve"]
