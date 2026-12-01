-- +goose Up
-- An application can use an issuer only when the issuer is on the
-- application's allowlist. The certhub_server system application is exempt:
-- its issuer comes from the server config (self_certificate.issuer).
create table public.application_issuers (
    application_id uuid not null,
    issuer_id uuid not null,
    created_at timestamp with time zone default now() not null,
    created_by_user_id uuid,
    constraint application_issuers_pkey primary key (application_id, issuer_id),
    constraint application_issuers_application_id_fkey foreign key (application_id) references public.applications(id) on delete cascade,
    constraint application_issuers_issuer_id_fkey foreign key (issuer_id) references public.issuers(id),
    constraint application_issuers_created_by_user_id_fkey foreign key (created_by_user_id) references public.users(id)
);

create index application_issuers_issuer_id_idx on public.application_issuers using btree (issuer_id);

-- Keep the current behavior for existing applications: allow the issuers that
-- their certificates use, and the active default issuer.
insert into public.application_issuers (application_id, issuer_id)
select distinct c.application_id, c.issuer_id
from public.certificates c
join public.applications a on a.id = c.application_id
where a.system_kind is null
on conflict do nothing;

insert into public.application_issuers (application_id, issuer_id)
select a.id, i.id
from public.applications a
cross join public.issuers i
where a.system_kind is null
  and i.is_default
  and i.status = 'active'
on conflict do nothing;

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

drop table public.application_issuers;
