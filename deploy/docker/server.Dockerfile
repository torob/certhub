FROM docker.io/library/alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS image-root
ARG TARGETOS=linux
ARG TARGETARCH
ARG BINARY_DIR=bin
RUN install -d -m 0755 /image-root/etc/certhub \
    && install -d -m 0755 /image-root/usr/local/bin \
    && install -d -o 65532 -g 65532 -m 0700 /image-root/var/lib/certhub/tls
COPY ${BINARY_DIR}/${TARGETOS}-${TARGETARCH}/certhub-server /image-root/usr/local/bin/certhub-server

FROM scratch
COPY --from=image-root /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=image-root /image-root/ /

USER 65532:65532
ENV CERTHUB_SERVER_CONFIG=/etc/certhub/server.yaml
ENTRYPOINT ["/usr/local/bin/certhub-server"]
CMD ["run"]
