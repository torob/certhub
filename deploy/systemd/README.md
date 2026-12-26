# Certhub systemd examples

The units expect secrets to be supplied by root-owned environment files such as
`/etc/certhub/server.env` or `/etc/certhub/cli.env`. systemd reads these files as
root, so give them mode `0600` before you write the secrets. These commands make
a new file, or keep the content of an existing one:

```bash
touch /etc/certhub/server.env
chmod 0600 /etc/certhub/server.env
```

Do not put production secrets in these example files or in the unit definitions.
