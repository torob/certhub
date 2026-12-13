FROM docker.io/library/alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS certs

FROM scratch
ARG TARGETOS=linux
ARG TARGETARCH
ARG BINARY_DIR=bin
COPY --from=certs /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY ${BINARY_DIR}/${TARGETOS}-${TARGETARCH}/certhub-cli /usr/local/bin/certhub-cli

USER 65532:65532
ENTRYPOINT ["/usr/local/bin/certhub-cli"]
CMD ["run", "--config", "/etc/certhub/cli.yaml"]
