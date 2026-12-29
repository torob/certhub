# Certhub server with Docker Compose

This Compose setup runs PostgreSQL and the Certhub server. Keep secrets in
`.env`; `server.yaml` reads them through environment variable references.

As shipped, the server uses plain HTTP on `127.0.0.1:8080`, for a trial on this
host. Do the steps in [TLS for remote use](#tls-for-remote-use) before other
hosts connect to it.

## Setup

Create the environment file and replace the placeholder values:

```bash
cd deploy/docker/compose
test -e .env || install -m 0600 example.env .env
docker run --rm ghcr.io/torob/certhub-server:0.19.0 generate-encryption-key
```

Set `CERTHUB_ENCRYPTION_KEY` in `.env` to the generated value and choose a
strong `CERTHUB_POSTGRES_PASSWORD`. With these two values, a person can read all
stored private keys, so keep the mode of `.env` at `0600`.

## Bootstrap

Run bootstrap interactively. Do not pass `-T`; prompts need a TTY. Values
provided as flags are reused, and missing values are prompted.

```bash
docker compose --env-file .env run --rm server bootstrap create-admin --interactive
docker compose --env-file .env run --rm server bootstrap create-issuer --interactive
docker compose --env-file .env run --rm server bootstrap create-dns-provider --interactive
docker compose --env-file .env run --rm server bootstrap add-dns-provider-zone --interactive
```

For DNS provider setup, paste the raw Cloudflare API token or ArvanCloud API key
when prompted. Do not wrap it in JSON.

For the issuer, use Let's Encrypt staging first if you want a dry run:

```text
https://acme-staging-v02.api.letsencrypt.org/directory
```

Use production when ready for a trusted certificate:

```text
https://acme-v02.api.letsencrypt.org/directory
```

## Start

Start the Certhub server:

```bash
docker compose --env-file .env up -d server
docker compose --env-file .env logs -f server
```

The server applies pending migrations before it starts. Open
`http://127.0.0.1:8080` on this host, or use an SSH tunnel from your computer:

```bash
ssh -L 8080:127.0.0.1:8080 <this host>
```

## TLS for remote use

Passwords, tokens, and private keys go through the server port, so other hosts
must use HTTPS. With the shipped `server.yaml`, the server creates no certificate
for itself. Use one of the two setups below. Set `server.public_hostname` to the
public DNS name of this host; the server then refuses requests for other names.
After the changes, create the server container again:

```bash
docker compose --env-file .env up -d --force-recreate server
```

### TLS proxy on this host

Run a proxy (for example nginx or Caddy) that ends TLS and sends the requests to
`http://127.0.0.1:8080` with the original `Host`, `X-Forwarded-For`, and
`X-Forwarded-Proto` headers. Change these keys in `server.yaml`:

```yaml
http:
  bind_addr: ":8080"
  require_https: true
  trusted_proxy_cidrs: ["172.18.0.1/32"]
server:
  public_hostname: "certhub.example.com"
```

For the server, the connections of the proxy come from the gateway address of the
Compose network, and the server log shows it as `source_ip`. The address can
change after `docker compose down`. This command shows it:

```bash
docker network inspect certhub_default --format '{{(index .IPAM.Config 0).Gateway}}'
```

### Certificate from Certhub

The server can get a certificate for itself through DNS-01. First create the
issuer and a DNS provider with the zone of the host name, as in
[Bootstrap](#bootstrap). Then change these keys in `server.yaml`. `issuer` is the
name of that issuer:

```yaml
http:
  bind_addr: ":8080"
  require_https: true
  trusted_proxy_cidrs: []
server:
  public_hostname: "certhub.example.com"
tls:
  cert_file: "/var/lib/certhub/tls/current/fullchain.pem"
  key_file: "/var/lib/certhub/tls/current/privkey.pem"
self_certificate:
  sync_enabled: true
  output_dir: "/var/lib/certhub/tls"
  issuer: "letsencrypt"
```

In `.env`, set the address and the port to which other hosts connect. `0.0.0.0`
is all IPv4 addresses of this host. For IPv6, add `[::]:443:8080` to
`services.server.ports` in a `compose.override.yaml` of your own:

```text
CERTHUB_SERVER_ADDRESS=0.0.0.0
CERTHUB_SERVER_PORT=443
```

The server writes the certificate under the `server-data` volume, and HTTPS works
after the first certificate is issued.

## Upgrade from an earlier version of this example

Earlier versions published the server port on all addresses of the host. Now the
default is `127.0.0.1`. Before you update `compose.yaml`:

- If other hosts connect to this server directly and it serves its own TLS
  certificate, set `CERTHUB_SERVER_ADDRESS=0.0.0.0` in `.env`. See
  [Certificate from Certhub](#certificate-from-certhub) for IPv6.
- If other hosts connect with plain HTTP, do the steps in
  [TLS for remote use](#tls-for-remote-use).
- If a proxy on this host connects to `127.0.0.1`, you do not need an address.

The `.env` of earlier versions selects the server release `0.1.0`. Set
`CERTHUB_IMAGE_TAG` in `.env` to the release in the new `example.env`, or to a
newer one. The new server applies its migrations at the start, so make a dump of
the database first.

The earlier steps also made a `.env` that other local users can read. Run
`chmod 0600 .env`.

The default key type is `ecdsa-p384`. In releases up to `0.18.1` it was
`ecdsa-p256`. The key type is part of the certificate identity:

- If `self_certificate.sync_enabled` is `true` and `self_certificate.key_type` is
  not set, the new server replaces its own certificate with a P-384 certificate.
  It uses the old files until the new ones are ready. To keep the old key type,
  set `key_type: "ecdsa-p256"` before the upgrade.
- API clients that send no `key_type` select the P-384 certificate. They get
  `certificate_not_found` for its material until they request the certificate.
- The old P-256 certificates of the applications continue to renew. Disable or
  delete them when nothing uses them.

## Upgrade PostgreSQL to a new major version

This example uses PostgreSQL 19. Earlier versions of it used PostgreSQL 16 and
mounted the `postgres-data` volume at `/var/lib/postgresql/data`. PostgreSQL 19
cannot read a PostgreSQL 16 data directory, and the PostgreSQL 18 and newer
images keep their data under `/var/lib/postgresql`. To move an existing
installation, dump the database with the old `compose.yaml`, then restore it
into a new volume with the new one. The dump has all password hashes, token
hashes, and encrypted private keys, so only you must be able to read it:

```bash
# With the old compose.yaml:
docker compose --env-file .env stop server
rm -f certhub.dump # an old file would keep its mode
(umask 077 && docker compose --env-file .env exec -T postgres pg_dump -U certhub -d certhub -Fc > certhub.dump)
docker compose --env-file .env down
# Check certhub.dump (for example with pg_restore --list) before you remove the old volume.
docker volume rm certhub_postgres-data

# With the new compose.yaml:
docker compose --env-file .env up -d postgres
docker compose --env-file .env exec -T postgres pg_restore -U certhub -d certhub --no-owner < certhub.dump
docker compose --env-file .env up -d server
# Sign in and check your Applications and certificates. Then delete the dump:
rm certhub.dump
```

## Useful Commands

```bash
docker compose --env-file .env ps
docker compose --env-file .env logs -f postgres
docker compose --env-file .env restart server
docker compose --env-file .env down
```

To inspect command help:

```bash
docker compose --env-file .env run --rm server --help
docker compose --env-file .env run --rm server bootstrap --help
```
