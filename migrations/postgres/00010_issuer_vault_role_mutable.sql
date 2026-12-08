-- +goose Up
-- The Vault role of a vault issuer becomes mutable. A Vault admin can change
-- the role settings in Vault at any time, so locking the role name in Certhub
-- gives little protection. The Vault mount stays immutable: revocation of
-- existing certificates calls POST /v1/<mount>/revoke with the current mount,
-- so a new mount would send revocations to a CA that did not sign them.
-- +goose StatementBegin
create or replace function public.certhub_reject_issuer_immutable_update() returns trigger
    language plpgsql
    as $$
begin
    if old.name is distinct from new.name
        or old.type is distinct from new.type
        or old.directory_url is distinct from new.directory_url
        or old.vault_mount is distinct from new.vault_mount then
        raise exception 'issuer identity fields are immutable';
    end if;
    return new;
end;
$$;
-- +goose StatementEnd

-- +goose Down
-- Make the Vault role immutable again. Rows keep their current role.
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
