FROM docker.io/library/alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS certs

FROM scratch
ARG TARGETOS=linux
ARG TARGETARCH
ARG BINARY_DIR=bin
COPY --from=certs /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY ${BINARY_DIR}/${TARGETOS}-${TARGETARCH}/certhub-cli /usr/local/bin/certhub-cli

USER 65532:65532
ENTRYPOINT ["/usr/local/bin/certhub-cli"]
CMD ["run", "--config", "/etc/certhub/cli.yaml"]
