-- +goose Up
-- Revocation at the issuing CA is no longer ACME-only: vault issuers revoke
-- through the Vault PKI revoke API. Rename the acme_revocation_* columns to
-- issuer_revocation_*. The CHECK constraints keep their generic names, and
-- Postgres updates their expressions with the column rename.
alter table public.certificate_versions rename column acme_revocation_status to issuer_revocation_status;
alter table public.certificate_versions rename column acme_revocation_attempts to issuer_revocation_attempts;
alter table public.certificate_versions rename column acme_revoked_at to issuer_revoked_at;
alter table public.certificate_versions rename column acme_revocation_failure_code to issuer_revocation_failure_code;
alter table public.certificate_versions rename column acme_revocation_failure_message to issuer_revocation_failure_message;

-- +goose Down
-- These three migrations (00007 to 00009) ship in one release, and no
-- release has schema 7 or 8. Refuse the rollback before any change while a
-- vault issuer exists, so a refused rollback never leaves a half-rolled-back
-- schema that no server version accepts.
-- +goose StatementBegin
do $$
begin
    if exists (select 1 from public.issuers where type = 'vault') then
        raise exception 'cannot roll back vault issuers while vault issuers exist'
            using hint = 'Disable and remove the certificates of each vault issuer, then delete the vault issuer rows before this rollback.';
    end if;
end;
$$;
-- +goose StatementEnd

alter table public.certificate_versions rename column issuer_revocation_failure_message to acme_revocation_failure_message;
alter table public.certificate_versions rename column issuer_revocation_failure_code to acme_revocation_failure_code;
alter table public.certificate_versions rename column issuer_revoked_at to acme_revoked_at;
alter table public.certificate_versions rename column issuer_revocation_attempts to acme_revocation_attempts;
alter table public.certificate_versions rename column issuer_revocation_status to acme_revocation_status;
