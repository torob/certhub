package applications

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/torob/certhub/internal/storage"
)

// ApplicationIssuer is one entry of an application's issuer allowlist. An
// application can use an issuer only when the issuer is on its allowlist. The
// certhub_server system application is exempt: its issuer comes from the
// server config.
type ApplicationIssuer struct {
	ApplicationID   string
	IssuerID        string
	IssuerName      string
	IssuerType      string
	IssuerStatus    string
	CreatedAt       time.Time
	CreatedByUserID *string
}

type AddApplicationIssuerParams struct {
	ApplicationID   string
	IssuerID        string
	CreatedByUserID *string
}

type ListApplicationIssuersResult struct {
	Issuers []ApplicationIssuer
	Limit   int
	Offset  int
	Total   int64
}

const applicationIssuerSelectSQL = `ai.application_id, ai.issuer_id, i.name, i.type, i.status, ai.created_at, ai.created_by_user_id`

func (r Repository) AddApplicationIssuer(ctx context.Context, params AddApplicationIssuerParams) (ApplicationIssuer, error) {
	if err := storage.ValidateUUID(params.ApplicationID, "application_id"); err != nil {
		return ApplicationIssuer{}, err
	}
	if err := storage.ValidateUUID(params.IssuerID, "issuer_id"); err != nil {
		return ApplicationIssuer{}, err
	}
	if params.CreatedByUserID != nil {
		if err := storage.ValidateUUID(*params.CreatedByUserID, "created_by_user_id"); err != nil {
			return ApplicationIssuer{}, err
		}
	}
	entry, err := scanApplicationIssuer(r.db.QueryRow(ctx, `
with inserted as (
    insert into application_issuers (application_id, issuer_id, created_by_user_id)
    values ($1, $2, $3)
    returning application_id, issuer_id, created_at, created_by_user_id
)
select `+applicationIssuerSelectSQL+`
from inserted ai
join issuers i on i.id = ai.issuer_id`, params.ApplicationID, params.IssuerID, params.CreatedByUserID))
	if err != nil {
		return ApplicationIssuer{}, fmt.Errorf("add application issuer: %w", err)
	}
	return entry, nil
}

func (r Repository) ListApplicationIssuers(ctx context.Context, applicationID string, opts storage.ListOptions) ([]ApplicationIssuer, error) {
	if err := storage.ValidateUUID(applicationID, "application_id"); err != nil {
		return nil, err
	}
	normalized, err := storage.NormalizeListOptions(opts)
	if err != nil {
		return nil, err
	}
	rows, err := r.db.Query(ctx, `
select `+applicationIssuerSelectSQL+`
from application_issuers ai
join issuers i on i.id = ai.issuer_id
where ai.application_id = $1
order by i.name asc, ai.issuer_id asc
limit $2 offset $3`, applicationID, normalized.Limit, normalized.Offset)
	if err != nil {
		return nil, fmt.Errorf("list application issuers: %w", err)
	}
	defer rows.Close()
	var out []ApplicationIssuer
	for rows.Next() {
		entry, err := scanApplicationIssuer(rows)
		if err != nil {
			return nil, fmt.Errorf("list application issuers: %w", err)
		}
		out = append(out, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list application issuers: %w", err)
	}
	return out, nil
}

func (r Repository) CountApplicationIssuers(ctx context.Context, applicationID string) (int64, error) {
	if err := storage.ValidateUUID(applicationID, "application_id"); err != nil {
		return 0, err
	}
	var total int64
	if err := r.db.QueryRow(ctx, `select count(*)::bigint from application_issuers where application_id = $1`, applicationID).Scan(&total); err != nil {
		return 0, fmt.Errorf("count application issuers: %w", err)
	}
	return total, nil
}

func (r Repository) DeleteApplicationIssuer(ctx context.Context, applicationID, issuerID string) (bool, error) {
	if err := storage.ValidateUUID(applicationID, "application_id"); err != nil {
		return false, err
	}
	if err := storage.ValidateUUID(issuerID, "issuer_id"); err != nil {
		return false, err
	}
	tag, err := r.db.Exec(ctx, `delete from application_issuers where application_id = $1 and issuer_id = $2`, applicationID, issuerID)
	if err != nil {
		return false, fmt.Errorf("delete application issuer: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// ApplicationIssuerAllowed reports whether the application may use the
// issuer: the issuer is on the application's allowlist, or the application is
// the certhub_server system application.
func (r Repository) ApplicationIssuerAllowed(ctx context.Context, applicationID, issuerID string) (bool, error) {
	if err := storage.ValidateUUID(applicationID, "application_id"); err != nil {
		return false, err
	}
	if err := storage.ValidateUUID(issuerID, "issuer_id"); err != nil {
		return false, err
	}
	var allowed bool
	if err := r.db.QueryRow(ctx, `
select exists (
    select 1
    from applications a
    where a.id = $1
      and (
          a.system_kind is not null
          or exists (
              select 1
              from application_issuers ai
              where ai.application_id = a.id
                and ai.issuer_id = $2
          )
      )
)`, applicationID, issuerID).Scan(&allowed); err != nil {
		return false, fmt.Errorf("check application issuer: %w", err)
	}
	return allowed, nil
}

func scanApplicationIssuer(row scanner) (ApplicationIssuer, error) {
	var entry ApplicationIssuer
	var createdBy sql.NullString
	if err := row.Scan(&entry.ApplicationID, &entry.IssuerID, &entry.IssuerName, &entry.IssuerType, &entry.IssuerStatus, &entry.CreatedAt, &createdBy); err != nil {
		return ApplicationIssuer{}, err
	}
	if createdBy.Valid {
		entry.CreatedByUserID = &createdBy.String
	}
	return entry, nil
}

// ListApplicationIssuers lists the issuer allowlist. An admin or a manager of
// the application can read it.
func (s *Service) ListApplicationIssuers(ctx context.Context, actor Actor, applicationID string, opts storage.ListOptions) (ListApplicationIssuersResult, error) {
	if err := s.ready(); err != nil {
		return ListApplicationIssuersResult{}, err
	}
	if _, err := s.requireManager(ctx, actor, applicationID); err != nil {
		return ListApplicationIssuersResult{}, err
	}
	normalized, err := storage.NormalizeListOptions(opts)
	if err != nil {
		return ListApplicationIssuersResult{}, ErrInvalidRequest
	}
	items, err := s.repo.ListApplicationIssuers(ctx, applicationID, normalized)
	if err != nil {
		return ListApplicationIssuersResult{}, classifyReadError(err)
	}
	total, err := s.repo.CountApplicationIssuers(ctx, applicationID)
	if err != nil {
		return ListApplicationIssuersResult{}, classifyReadError(err)
	}
	return ListApplicationIssuersResult{Issuers: items, Limit: normalized.Limit, Offset: normalized.Offset, Total: total}, nil
}

// AddApplicationIssuer adds an issuer to the allowlist. Only a global admin
// can do it: the allowlist controls which CA (for example, the private Vault
// PKI) an application can use.
func (s *Service) AddApplicationIssuer(ctx context.Context, actor Actor, applicationID, issuerID string, auditCtx AuditContext) (ApplicationIssuer, error) {
	var result ApplicationIssuer
	err := s.withWriteTx(ctx, actor, func(txsvc *Service, actor Actor) error {
		if err := txsvc.ready(); err != nil {
			return err
		}
		if err := txsvc.requireAdmin(ctx, actor, applicationID); err != nil {
			return err
		}
		app, err := txsvc.requireMutableManager(ctx, actor, applicationID)
		if err != nil {
			return err
		}
		entry, err := txsvc.repo.AddApplicationIssuer(ctx, AddApplicationIssuerParams{
			ApplicationID:   applicationID,
			IssuerID:        issuerID,
			CreatedByUserID: &actor.ID,
		})
		if err != nil {
			return classifyWriteError(err)
		}
		result = entry
		return txsvc.auditApplicationEvent(ctx, actor.ID, "application_issuer_added", "application_issuer", &entry.IssuerID, app.ID, auditCtx, map[string]any{
			"application_id": app.ID,
			"issuer_id":      entry.IssuerID,
			"issuer_name":    entry.IssuerName,
		})
	})
	return result, err
}

// RemoveApplicationIssuer removes an issuer from the allowlist. The
// application then cannot create, renew, or read certificates of that issuer.
func (s *Service) RemoveApplicationIssuer(ctx context.Context, actor Actor, applicationID, issuerID string, auditCtx AuditContext) error {
	return s.withWriteTx(ctx, actor, func(txsvc *Service, actor Actor) error {
		if err := txsvc.ready(); err != nil {
			return err
		}
		if err := txsvc.requireAdmin(ctx, actor, applicationID); err != nil {
			return err
		}
		app, err := txsvc.requireMutableManager(ctx, actor, applicationID)
		if err != nil {
			return err
		}
		deleted, err := txsvc.repo.DeleteApplicationIssuer(ctx, applicationID, issuerID)
		if err != nil {
			return classifyWriteError(err)
		}
		if !deleted {
			return ErrNotFound
		}
		return txsvc.auditApplicationEvent(ctx, actor.ID, "application_issuer_removed", "application_issuer", &issuerID, app.ID, auditCtx, map[string]any{
			"application_id": app.ID,
			"issuer_id":      issuerID,
		})
	})
}
