-- +goose Up
-- Add the vault issuer type. A vault issuer signs leaves through the Vault PKI
-- sign API with AppRole login. It has no ACME account, no directory URL, and no
-- contact email. Its AppRole role_id and secret_id are stored together in one
-- encrypted envelope (vault_auth_encrypted), like dns_providers.credentials_encrypted.
alter table public.issuers
    alter column directory_url drop not null,
    alter column contact_email drop not null,
    add column vault_address text,
    add column vault_mount text,
    add column vault_role text,
    add column vault_auth_mount text,
    add column vault_auth_encrypted text,
    add column vault_auth_updated_at timestamp with time zone,
    drop constraint issuers_type_valid,
    add constraint issuers_type_valid check (type = any (array['acme'::text, 'vault'::text])),
    -- Each type has exactly its own fields. A vault issuer is never the default.
    add constraint issuers_type_fields check (
        (type = 'acme'
            and directory_url is not null
            and contact_email is not null
            and vault_address is null
            and vault_mount is null
            and vault_role is null
            and vault_auth_mount is null
            and vault_auth_encrypted is null
            and vault_auth_updated_at is null)
        or (type = 'vault'
            and directory_url is null
            and contact_email is null
            and vault_address is not null
            and vault_mount is not null
            and vault_role is not null
            and vault_auth_mount is not null
            and vault_auth_encrypted is not null
            and vault_auth_updated_at is not null
            and not is_default)
    ),
    add constraint issuers_vault_address_format check (
        vault_address is null
        or ((length(vault_address) <= 2048)
            and (vault_address ~ '^https://[^[:space:]@#]+'::text)
            and (vault_address !~ '[[:space:][:cntrl:]]'::text)
            and (vault_address !~ '^https://[^/]+@'::text)
            and (position('#' in vault_address) = 0))
    ),
    -- Vault mount and role names are single path segments. The Vault VM
    -- reverse proxy allowlist uses the same pattern.
    add constraint issuers_vault_path_segments_format check (
        (vault_mount is null or vault_mount ~ '^[A-Za-z0-9_](?:[A-Za-z0-9_.-]{0,126}[A-Za-z0-9_])?$')
        and (vault_role is null or vault_role ~ '^[A-Za-z0-9_](?:[A-Za-z0-9_.-]{0,126}[A-Za-z0-9_])?$')
        and (vault_auth_mount is null or vault_auth_mount ~ '^[A-Za-z0-9_](?:[A-Za-z0-9_.-]{0,126}[A-Za-z0-9_])?$')
    ),
    add constraint issuers_vault_auth_envelope_format check (
        vault_auth_encrypted is null
        or (((length(vault_auth_encrypted) >= 1) and (length(vault_auth_encrypted) <= 8192))
            and ("left"(vault_auth_encrypted, 1) = '{'::text))
    );

-- Only ACME issuers need an active ACME account to be active.
-- +goose StatementBegin
create or replace function public.certhub_require_active_issuer_account() returns trigger
    language plpgsql
    as $$
begin
    if new.type = 'acme' and new.status = 'active' and not exists (
        select 1
        from acme_accounts
        where issuer_id = new.id
          and status = 'active'
    ) then
        raise exception 'active issuers require an active ACME account';
    end if;
    return new;
end;
$$;
-- +goose StatementEnd

-- The Vault mount and role are part of the issuer identity, like the ACME
-- directory URL. The Vault address and the auth mount stay mutable.
-- +goose StatementBegin
create or replace function public.certhub_reject_issuer_immutable_update() returns trigger
    language plpgsql
    as $$
begin
    if old.name is distinct from new.name
        or old.type is distinct from new.type
        or old.directory_url is distinct from new.directory_url
        or old.vault_mount is distinct from new.vault_mount
        or old.vault_role is distinct from new.vault_role then
        raise exception 'issuer identity fields are immutable';
    end if;
    return new;
end;
$$;
-- +goose StatementEnd

-- +goose Down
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

-- +goose StatementBegin
create or replace function public.certhub_reject_issuer_immutable_update() returns trigger
    language plpgsql
    as $$
begin
    if old.name is distinct from new.name
        or old.type is distinct from new.type
        or old.directory_url is distinct from new.directory_url then
        raise exception 'issuer identity fields are immutable';
    end if;
    return new;
end;
$$;
-- +goose StatementEnd

-- +goose StatementBegin
create or replace function public.certhub_require_active_issuer_account() returns trigger
    language plpgsql
    as $$
begin
    if new.status = 'active' and not exists (
        select 1
        from acme_accounts
        where issuer_id = new.id
          and status = 'active'
    ) then
        raise exception 'active issuers require an active ACME account';
    end if;
    return new;
end;
$$;
-- +goose StatementEnd

alter table public.issuers
    drop constraint issuers_vault_auth_envelope_format,
    drop constraint issuers_vault_path_segments_format,
    drop constraint issuers_vault_address_format,
    drop constraint issuers_type_fields,
    drop constraint issuers_type_valid,
    add constraint issuers_type_valid check ((type = 'acme'::text)),
    drop column vault_auth_updated_at,
    drop column vault_auth_encrypted,
    drop column vault_auth_mount,
    drop column vault_role,
    drop column vault_mount,
    drop column vault_address,
    alter column contact_email set not null,
    alter column directory_url set not null;
