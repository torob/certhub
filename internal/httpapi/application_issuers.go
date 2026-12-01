package httpapi

import (
	"net/http"
	"time"

	appdomain "github.com/torob/certhub/internal/applications"
)

type applicationIssuerCreateRequest struct {
	IssuerID string `json:"issuer_id"`
}

type apiApplicationIssuer struct {
	ApplicationID   string    `json:"application_id"`
	IssuerID        string    `json:"issuer_id"`
	IssuerName      string    `json:"issuer_name"`
	IssuerType      string    `json:"issuer_type"`
	IssuerStatus    string    `json:"issuer_status"`
	CreatedAt       time.Time `json:"created_at"`
	CreatedByUserID *string   `json:"created_by_user_id,omitempty"`
}

func (s *Server) handleListApplicationIssuers(w http.ResponseWriter, r *http.Request, applicationID string) (int, string) {
	current, status, code, ok := s.authenticateUser(w, r)
	if !ok {
		return status, code
	}
	opts, err := parseListOptions(r)
	if err != nil {
		return writeApplicationError(w, appdomain.ErrInvalidRequest)
	}
	result, err := s.apps.ListApplicationIssuers(r.Context(), applicationActor(current), applicationID, opts)
	if err != nil {
		return writeApplicationError(w, err)
	}
	items := make([]apiApplicationIssuer, 0, len(result.Issuers))
	for _, entry := range result.Issuers {
		items = append(items, serializeApplicationIssuer(entry))
	}
	noStoreHeaders(w.Header())
	writeJSON(w, http.StatusOK, map[string]any{
		"issuers":    items,
		"pagination": pageMeta(result.Limit, result.Offset, result.Total),
	})
	return http.StatusOK, ""
}

func (s *Server) handleAddApplicationIssuer(w http.ResponseWriter, r *http.Request, reqctx RequestContext, applicationID string) (int, string) {
	current, status, code, ok := s.authenticateUser(w, r)
	if !ok {
		return status, code
	}
	var body applicationIssuerCreateRequest
	if err := decodeJSONBody(r, &body); err != nil || body.IssuerID == "" {
		return writeApplicationError(w, appdomain.ErrInvalidRequest)
	}
	entry, err := s.apps.AddApplicationIssuer(r.Context(), applicationActor(current), applicationID, body.IssuerID, applicationAuditContext(reqctx))
	if err != nil {
		return writeApplicationError(w, err)
	}
	noStoreHeaders(w.Header())
	writeJSON(w, http.StatusCreated, map[string]any{"issuer": serializeApplicationIssuer(entry)})
	return http.StatusCreated, ""
}

func (s *Server) handleRemoveApplicationIssuer(w http.ResponseWriter, r *http.Request, reqctx RequestContext, applicationID, issuerID string) (int, string) {
	current, status, code, ok := s.authenticateUser(w, r)
	if !ok {
		return status, code
	}
	if err := s.apps.RemoveApplicationIssuer(r.Context(), applicationActor(current), applicationID, issuerID, applicationAuditContext(reqctx)); err != nil {
		return writeApplicationError(w, err)
	}
	noStoreHeaders(w.Header())
	w.WriteHeader(http.StatusNoContent)
	return http.StatusNoContent, ""
}

func serializeApplicationIssuer(entry appdomain.ApplicationIssuer) apiApplicationIssuer {
	return apiApplicationIssuer{
		ApplicationID:   entry.ApplicationID,
		IssuerID:        entry.IssuerID,
		IssuerName:      entry.IssuerName,
		IssuerType:      entry.IssuerType,
		IssuerStatus:    entry.IssuerStatus,
		CreatedAt:       entry.CreatedAt,
		CreatedByUserID: entry.CreatedByUserID,
	}
}
