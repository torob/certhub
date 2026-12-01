package workers

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/torob/certhub/internal/certificates"
	security "github.com/torob/certhub/internal/crypto"
	issuerdomain "github.com/torob/certhub/internal/issuers"
	"github.com/torob/certhub/internal/storage"
	"github.com/torob/certhub/internal/vaultpki"
)

// completeVaultIssuance issues a leaf through the Vault PKI sign API. Certhub
// makes the key and the CSR, logs in with the issuer's AppRole, calls
// sign/<role>, checks the returned chain, and stores the leaf and the
// intermediate (never the root).
func (s *CertificateIssuanceService) completeVaultIssuance(ctx context.Context, workerID string, job certificates.IssuanceJob, cert certificates.Certificate, version certificates.CertificateVersion, issuer issuerdomain.Issuer) error {
	if issuer.Vault == nil {
		return issuanceFailure{code: "issuer_not_configured", err: errors.New("vault issuer has no vault configuration")}
	}
	creds, err := s.vaultCredentials(ctx, issuer)
	if err != nil {
		return err
	}
	signer, privateKeyPEM, keyFingerprint, err := s.versionPrivateKey(version, cert.KeyType)
	if err != nil {
		return err
	}
	_ = s.recordVersionEvent(ctx, job, version.ID, "certificate_private_key_ready", certificates.EventResultSuccess, map[string]any{
		"key_type": cert.KeyType,
	})
	encryptedKey := deref(version.PrivateKeyPEMEncrypted)
	if encryptedKey == "" {
		encryptedKey, err = s.KeySet.SealDatabaseValue([]byte(privateKeyPEM), certificatePrivateKeyAAD(version.ID))
		if err != nil {
			return issuanceFailure{code: "private_key_encrypt_failed", err: err}
		}
	}
	version, err = s.Certificates.PrepareIssuingVersion(ctx, certificates.PrepareIssuingVersionParams{
		CertificateVersionID:   version.ID,
		PrivateKeyPEMEncrypted: encryptedKey,
		KeyFingerprintSHA256:   keyFingerprint,
	})
	if err != nil {
		return issuanceFailure{code: "certificate_version_prepare_failed", err: err}
	}
	_ = s.recordVersionEvent(ctx, job, version.ID, "certificate_version_prepared", certificates.EventResultSuccess, map[string]any{
		"issuer_type": string(issuer.Type),
	})
	_, _ = s.Certificates.UpdateCertificateIssuanceStatus(ctx, certificates.UpdateCertificateIssuanceStatusParams{CertificateID: cert.ID, Status: certificates.StatusIssuing})
	csrDER, err := csrForCertificate(signer, cert.NormalizedSANs)
	if err != nil {
		return issuanceFailure{code: "csr_generation_failed", err: err}
	}
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))

	callCtx, cancel := s.orderContext(ctx)
	defer cancel()
	token, err := s.Vault.Login(callCtx, issuer.Vault.Address, issuer.Vault.AuthMount, creds)
	if err != nil {
		return vaultFailure("vault_login", err)
	}
	defer s.revokeVaultToken(ctx, issuer.Vault.Address, token)
	result, err := s.Vault.Sign(callCtx, vaultpki.SignRequest{
		Address:    issuer.Vault.Address,
		Token:      token,
		Mount:      issuer.Vault.Mount,
		Role:       issuer.Vault.Role,
		CSRPEM:     csrPEM,
		CommonName: cert.NormalizedSANs[0],
		AltNames:   cert.NormalizedSANs,
	})
	if err != nil {
		return vaultFailure("vault_sign", err)
	}
	chain, err := vaultpki.VerifySignedLeaf(vaultpki.VerifyParams{
		CertificatePEM: result.CertificatePEM,
		IssuingCAPEM:   result.IssuingCAPEM,
		PublicKey:      signer.Public(),
		DNSNames:       cert.NormalizedSANs,
		Now:            time.Now(),
	})
	if err != nil {
		return issuanceFailure{code: "vault_certificate_invalid", err: err}
	}
	_ = s.recordVersionEvent(ctx, job, version.ID, "vault_certificate_signed", certificates.EventResultSuccess, map[string]any{
		"vault_mount":        issuer.Vault.Mount,
		"vault_role":         issuer.Vault.Role,
		"serial_number":      vaultpki.FormatSerial(chain.Leaf.SerialNumber),
		"issuing_ca_subject": chain.Intermediate.Subject.String(),
	})
	material, err := materialFromDERChain([][]byte{chain.Leaf.Raw, chain.Intermediate.Raw}, privateKeyPEM, keyFingerprint, s.KeySet)
	if err != nil {
		return err
	}
	if err := s.checkActiveValidVersionLimit(ctx, version, "certificate_material_store"); err != nil {
		return err
	}
	_, err = s.Certificates.StoreMaterial(ctx, certificates.StoreMaterialParams{
		JobID:                  job.ID,
		WorkerID:               workerID,
		CertificateVersionID:   version.ID,
		CertPEM:                material.certPEM,
		ChainPEM:               material.chainPEM,
		FullchainPEM:           material.fullchainPEM,
		PrivateKeyPEMEncrypted: encryptedKey,
		NotBefore:              material.notBefore,
		NotAfter:               material.notAfter,
		SerialNumber:           material.serialNumber,
		FingerprintSHA256:      material.fingerprint,
		KeyFingerprintSHA256:   keyFingerprint,
		MaterialETag:           material.etag,
	})
	if err != nil {
		if isPostgresP0001(err) {
			return certificateVersionOverlapFailure(certificates.MaxActiveValidVersions, "certificate_material_store")
		}
		return issuanceFailure{code: "certificate_material_store_failed", err: err}
	}
	_ = s.recordVersionEvent(ctx, job, version.ID, "certificate_material_stored", certificates.EventResultSuccess, map[string]any{
		"not_before":    material.notBefore,
		"not_after":     material.notAfter,
		"serial_number": material.serialNumber,
		"material_etag": material.etag,
	})
	return nil
}

// completeVaultRevocation revokes each revoked version of the certificate in
// Vault, by serial number. It logs in once for all versions.
func (s *CertificateIssuanceService) completeVaultRevocation(ctx context.Context, cert certificates.Certificate, issuer issuerdomain.Issuer) error {
	if issuer.Vault == nil {
		return issuanceFailure{code: "issuer_not_configured", err: errors.New("vault issuer has no vault configuration")}
	}
	versions, err := s.Certificates.ListVersions(ctx, certificates.ListVersionsParams{
		CertificateID: cert.ID,
		ListOptions:   storage.ListOptions{Limit: storage.MaxListLimit},
	})
	if err != nil {
		return issuanceFailure{code: "certificate_versions_unavailable", err: err}
	}
	var pending []certificates.CertificateVersion
	for _, version := range versions {
		if version.Status != certificates.VersionStatusRevoked || version.CertPEM == nil {
			continue
		}
		if version.IssuerRevocationStatus != nil && *version.IssuerRevocationStatus == certificates.IssuerRevocationSucceeded {
			continue
		}
		pending = append(pending, version)
	}
	if len(pending) == 0 {
		return nil
	}
	creds, err := s.vaultCredentials(ctx, issuer)
	if err != nil {
		return err
	}
	callCtx, cancel := s.orderContext(ctx)
	defer cancel()
	token, err := s.Vault.Login(callCtx, issuer.Vault.Address, issuer.Vault.AuthMount, creds)
	if err != nil {
		return vaultFailure("vault_login", err)
	}
	defer s.revokeVaultToken(ctx, issuer.Vault.Address, token)

	// Collect failures into one message without newlines, so the job failure
	// message stays a single line.
	var failures []string
	failureCode := ""
	for _, version := range pending {
		certDER, err := firstCertificateDER(*version.CertPEM)
		var leaf *x509.Certificate
		if err == nil {
			leaf, err = x509.ParseCertificate(certDER)
		}
		if err != nil {
			code := "issuer_revocation_certificate_invalid"
			message := failureMessage(err)
			_, _ = s.Certificates.MarkIssuerRevocationFailed(ctx, certificates.MarkIssuerRevocationParams{CertificateVersionID: version.ID, FailureCode: code, FailureMessage: &message})
			failures = append(failures, fmt.Sprintf("version %d: %s", version.Version, message))
			failureCode = firstNonEmpty(failureCode, code)
			continue
		}
		if err := s.Vault.Revoke(callCtx, issuer.Vault.Address, token, issuer.Vault.Mount, vaultpki.FormatSerial(leaf.SerialNumber)); err != nil {
			code := "vault_revocation_rejected"
			if vaultpki.IsRetryable(err) {
				code = "vault_revocation_failed"
			}
			message := failureMessage(err)
			_, _ = s.Certificates.MarkIssuerRevocationFailed(ctx, certificates.MarkIssuerRevocationParams{CertificateVersionID: version.ID, FailureCode: code, FailureMessage: &message})
			failures = append(failures, fmt.Sprintf("version %d: %s", version.Version, message))
			// A retryable failure makes the whole job retryable.
			if code == "vault_revocation_failed" {
				failureCode = code
			} else {
				failureCode = firstNonEmpty(failureCode, code)
			}
			continue
		}
		if _, err := s.Certificates.MarkIssuerRevocationSucceeded(ctx, certificates.MarkIssuerRevocationParams{CertificateVersionID: version.ID}); err != nil {
			failures = append(failures, fmt.Sprintf("version %d: %s", version.Version, failureMessage(err)))
			failureCode = "issuer_revocation_record_failed"
		}
	}
	if len(failures) == 0 {
		return nil
	}
	return issuanceFailure{code: failureCode, err: errors.New(strings.Join(failures, "; "))}
}

// vaultCredentials opens the sealed AppRole credentials of a vault issuer.
func (s *CertificateIssuanceService) vaultCredentials(ctx context.Context, issuer issuerdomain.Issuer) (vaultpki.Credentials, error) {
	encrypted, err := s.Issuers.GetVaultAuthEncrypted(ctx, issuer.ID)
	if err != nil {
		return vaultpki.Credentials{}, issuanceFailure{code: "issuer_credentials_unavailable", err: errors.New("vault issuer credentials are not available")}
	}
	creds, err := issuerdomain.OpenVaultCredentials(s.KeySet, issuer.ID, encrypted)
	if err != nil {
		return vaultpki.Credentials{}, issuanceFailure{code: "issuer_credentials_unavailable", err: errors.New("vault issuer credentials cannot be decrypted")}
	}
	return creds, nil
}

// revokeVaultToken drops the login token. It is best effort: the token
// expires by its AppRole token_ttl anyway.
func (s *CertificateIssuanceService) revokeVaultToken(ctx context.Context, address string, token vaultpki.Token) {
	revokeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	_ = s.Vault.RevokeSelf(revokeCtx, address, token)
}

// vaultFailure maps a Vault error to a failure code. A network error, 429,
// or 5xx (for example, a sealed Vault) is retryable (<prefix>_failed). A
// refused request (<prefix>_rejected) is not.
func vaultFailure(prefix string, err error) error {
	code := prefix + "_rejected"
	if vaultpki.IsRetryable(err) {
		code = prefix + "_failed"
	}
	return issuanceFailure{code: code, err: err}
}

// failureMessage is a redacted, single-line, bounded error message.
func failureMessage(err error) string {
	return singleLineMessage(security.RedactString(err.Error()), maxFailureMessageBytes)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}
