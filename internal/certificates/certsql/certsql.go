// Package certsql holds SQL expressions about certificates that more than one
// repository needs. The applications repository counts certificates that
// need attention, and it cannot import the certificates package (that package
// imports applications). Every function takes the SQL name of the
// certificates row (an alias such as "c", or "certificates" in a RETURNING
// clause) and returns an expression that reads only that row and other
// tables.
package certsql

import "strings"

// AttentionReason is a reason why a certificate needs an operator. The order
// of AttentionReasons is the order in the attention_reasons array.
type AttentionReason string

const (
	AttentionIssuanceFailed         AttentionReason = "issuance_failed"
	AttentionRenewalFailed          AttentionReason = "renewal_failed"
	AttentionRenewalOverdue         AttentionReason = "renewal_overdue"
	AttentionExpired                AttentionReason = "expired"
	AttentionIssuerDisabled         AttentionReason = "issuer_disabled"
	AttentionIssuerRevocationFailed AttentionReason = "issuer_revocation_failed"
)

var AttentionReasons = []AttentionReason{
	AttentionIssuanceFailed,
	AttentionRenewalFailed,
	AttentionRenewalOverdue,
	AttentionExpired,
	AttentionIssuerDisabled,
	AttentionIssuerRevocationFailed,
}

// ActiveValidNotAfter is not_after of the newest active valid version: the
// same version definition as the renewal worker (valid, with all material,
// inside its validity window). It is NULL when no such version exists.
func ActiveValidNotAfter(row string) string {
	return `(select av.not_after
    from certificate_versions av
    where av.certificate_id = ` + row + `.id
      and av.status = 'valid'
      and av.cert_pem is not null
      and av.chain_pem is not null
      and av.fullchain_pem is not null
      and av.private_key_pem is not null
      and av.material_etag is not null
      and av.not_before <= now()
      and av.not_after > now()
    order by av.version desc
    limit 1)`
}

// NewestValidNotAfter is not_after of the newest version with status valid.
// It is the key of the expires_before filter and of the expiry sort orders.
func NewestValidNotAfter(row string) string {
	return `(select nv.not_after
    from certificate_versions nv
    where nv.certificate_id = ` + row + `.id
      and nv.status = 'valid'
    order by nv.version desc
    limit 1)`
}

func renewalWindow(row string) string {
	return `((select ri.renewal_window_seconds from issuers ri where ri.id = ` + row + `.issuer_id) * interval '1 second')`
}

// RenewalNotBefore is the time when the renewal window of the newest active
// valid version starts. It is NULL when no active valid version exists.
func RenewalNotBefore(row string) string {
	return `(` + ActiveValidNotAfter(row) + ` - ` + renewalWindow(row) + `)`
}

func attentionConditions(row string) []string {
	activeNotAfter := ActiveValidNotAfter(row)
	return []string{
		// issuance_failed
		row + `.status = 'failed'`,
		// renewal_failed: the newest attempt is a failed renewal or key
		// rotation, and an older version still serves clients.
		`coalesce((select lv.status = 'failed' and lv.reason in ('renewal', 'key_rotation')
        from certificate_versions lv
        where lv.certificate_id = ` + row + `.id
        order by lv.version desc
        limit 1), false)
      and ` + activeNotAfter + ` is not null`,
		// renewal_overdue: more than half of the renewal window passed and
		// no version is issuing.
		row + `.enabled
      and not exists (select 1 from certificate_versions iv where iv.certificate_id = ` + row + `.id and iv.status = 'issuing')
      and now() >= ` + activeNotAfter + ` - ` + renewalWindow(row) + ` / 2`,
		// expired
		row + `.status = 'expired' and ` + row + `.enabled`,
		// issuer_disabled
		row + `.enabled
      and ` + row + `.status not in ('revoked', 'deleted')
      and (select di.status from issuers di where di.id = ` + row + `.issuer_id) = 'disabled'`,
		// issuer_revocation_failed
		`exists (select 1 from certificate_versions rv where rv.certificate_id = ` + row + `.id and rv.issuer_revocation_status = 'failed')`,
	}
}

// AttentionReasonsArray is a text[] with the attention reasons of the row, in
// the order of AttentionReasons. It is an empty array when no reason applies.
func AttentionReasonsArray(row string) string {
	conditions := attentionConditions(row)
	parts := make([]string, 0, len(conditions))
	for i, condition := range conditions {
		parts = append(parts, `case when coalesce((`+condition+`), false) then '`+string(AttentionReasons[i])+`' end`)
	}
	return `array_remove(array[` + strings.Join(parts, ",\n    ") + `]::text[], null)`
}

// NeedsAttention is true when at least one attention reason applies.
func NeedsAttention(row string) string {
	conditions := attentionConditions(row)
	parts := make([]string, 0, len(conditions))
	for _, condition := range conditions {
		parts = append(parts, `coalesce((`+condition+`), false)`)
	}
	return `(` + strings.Join(parts, "\n    or ") + `)`
}
