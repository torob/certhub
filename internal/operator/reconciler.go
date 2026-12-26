package operator

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	stderrors "errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"time"

	"github.com/torob/certhub/pkg/certhubclient"
	certerrors "github.com/torob/certhub/pkg/errors"
	"github.com/torob/certhub/pkg/material"
	"github.com/torob/certhub/pkg/netretry"
)

var (
	ErrNotFound        = stderrors.New("not found")
	ErrDeletionPending = stderrors.New("deletion pending")
)

type KubernetesClient interface {
	GetSecret(ctx context.Context, namespace, name string) (*Secret, error)
	CreateOrUpdateSecret(ctx context.Context, secret *Secret) error
	SetSecretOwnerReferences(ctx context.Context, secret *Secret, ownerReferences []OwnerReference) error
	DeleteSecret(ctx context.Context, namespace, name string, expected *Secret) error
	UpdateStatus(ctx context.Context, cert *CerthubCertificate) error
	UpdateFinalizers(ctx context.Context, cert *CerthubCertificate, finalizers []string) error
	EmitEvent(ctx context.Context, event Event) error
}

type BackendClient interface {
	GetTLSMaterial(ctx context.Context, criteria certhubclient.CertificateCriteria, opts certhubclient.RequestOptions) (*material.TLSMaterial, certhubclient.ResponseMeta, error)
	EnsureCertificate(ctx context.Context, criteria certhubclient.CertificateCriteria, opts certhubclient.RequestOptions) (*certhubclient.CertificateResponse, certhubclient.ResponseMeta, error)
}

type Reconciler struct {
	Kube           KubernetesClient
	Backend        BackendClient
	Metrics        *Metrics
	ResyncInterval time.Duration
	Backoff        time.Duration
	// RetryPolicy repeats a request that failed for a moment. A reconcile
	// sends each request once and returns RetryRequest, so the wait between
	// two tries is in the queue and not in a worker.
	RetryPolicy  netretry.Policy
	Now          func() time.Time
	NewRequestID func(*CerthubCertificate) string

	// attempt is the number of this try, starting at 1.
	attempt int
	// creations is nil when the new certificates of a namespace have no limit.
	creations *creationLimiter
}

type Result struct {
	RequeueAfter time.Duration
	Result       string
	BackendCode  string
	// RetryWithBackoff marks a transient failure. The runtime requeues the
	// Certificate with per-object exponential backoff that starts at
	// RequeueAfter and resets after the next successful reconcile.
	RetryWithBackoff bool
	// RetryRequest marks a request that failed for a moment and has tries
	// left. The runtime repeats the reconcile after RequeueAfter. The status
	// does not change before the last try.
	RetryRequest bool
	// Pending marks a Certificate that waits for Certhub. The runtime doubles
	// RequeueAfter for each reconcile in a row that finds it still pending.
	Pending bool
}

func reconcileResult(result string, requeueAfter time.Duration) Result {
	return Result{Result: result, RequeueAfter: requeueAfter}
}

func backendResult(result, code string, requeueAfter time.Duration) Result {
	return Result{Result: result, BackendCode: code, RequeueAfter: requeueAfter}
}

func failureResult(result string, backoff time.Duration) Result {
	return Result{Result: result, RequeueAfter: backoff, RetryWithBackoff: true}
}

func backendFailureResult(result, code string, backoff time.Duration) Result {
	return Result{Result: result, BackendCode: code, RequeueAfter: backoff, RetryWithBackoff: true}
}

func pendingResult(result, code string, requeueAfter time.Duration) Result {
	return Result{Result: result, BackendCode: code, RequeueAfter: requeueAfter, Pending: true}
}

func NewReconciler(kube KubernetesClient, backend BackendClient) *Reconciler {
	return &Reconciler{
		Kube:           kube,
		Backend:        backend,
		Metrics:        NewMetrics(),
		ResyncInterval: 6 * time.Hour,
		Backoff:        time.Minute,
		Now:            func() time.Time { return time.Now().UTC() },
		NewRequestID: func(cert *CerthubCertificate) string {
			return fmt.Sprintf("operator-%s-%d", cert.Metadata.UID, time.Now().UnixNano())
		},
		creations: newCreationLimiter(defaultMaxNewCertificatesPerDay),
	}
}

// NewHTTPBackendFromConfig returns a client that sends each request once. The
// scheduler repeats a failed request with cfg.RetryPolicy.
func NewHTTPBackendFromConfig(cfg Config) (*certhubclient.Client, error) {
	return certhubclient.New(cfg.CerthubURL, cfg.Token, certhubclient.WithUserAgent("certhub-operator"), certhubclient.WithHTTPClient(BackendHTTPClient(cfg)), certhubclient.WithRetryPolicy(netretry.Policy{}))
}

func (r *Reconciler) Reconcile(ctx context.Context, cert *CerthubCertificate) (Result, error) {
	if r == nil || r.Kube == nil || r.Backend == nil {
		return Result{}, stderrors.New("operator reconciler is not configured")
	}
	if cert == nil {
		return Result{}, stderrors.New("CerthubCertificate is required")
	}
	if r.Now == nil {
		r.Now = func() time.Time { return time.Now().UTC() }
	}
	if r.NewRequestID == nil {
		r.NewRequestID = func(cert *CerthubCertificate) string {
			return fmt.Sprintf("operator-%s-%d", cert.Metadata.UID, r.Now().UnixNano())
		}
	}
	if r.ResyncInterval == 0 {
		r.ResyncInterval = 6 * time.Hour
	}
	if r.Backoff == 0 {
		r.Backoff = time.Minute
	}
	if cert.Metadata.DeletionTimestamp != nil {
		return r.reconcileDelete(ctx, cert)
	}

	normalized, err := ValidateCertificateSpec(cert.Spec)
	if err != nil {
		previousStatus := cloneCertificateStatus(cert.Status)
		r.setStatus(cert, PhaseFailed, Sanitize(err.Error()),
			condition(ConditionAccepted, ConditionFalse, "InvalidSpec", err.Error(), r.Now()),
			condition(ConditionReady, ConditionFalse, "InvalidSpec", err.Error(), r.Now()),
		)
		if result, ok, _ := r.updateStatus(ctx, cert, previousStatus); !ok {
			return result, nil
		}
		r.Metrics.IncReconcile("invalid")
		return reconcileResult("invalid", 0), nil
	}
	// The finalizer must be durable before a Secret can acquire an owner
	// reference, so a Delete policy Secret is always cleaned up through the
	// operator. Retain Secrets never carry an owner reference: foreground
	// deletion garbage-collects dependents while the owner still exists, so
	// the finalizer alone cannot protect them.
	if !slices.Contains(cert.Metadata.Finalizers, Finalizer) {
		next := append([]string(nil), cert.Metadata.Finalizers...)
		next = append(next, Finalizer)
		if err := r.Kube.UpdateFinalizers(ctx, cert, next); err != nil {
			r.Metrics.IncReconcile("finalizer_failed")
			return failureResult("finalizer_failed", r.Backoff), err
		}
		cert.Metadata.Finalizers = next
	}

	secret, err := r.Kube.GetSecret(ctx, cert.Metadata.Namespace, cert.Spec.SecretName)
	if err != nil && !stderrors.Is(err, ErrNotFound) {
		if result, ok := r.retryRead(err); ok {
			return result, nil
		}
		r.failTransient(ctx, cert, "SecretReadFailed", err.Error())
		r.Metrics.IncReconcile("secret_read_failed")
		return failureResult("secret_read_failed", r.Backoff), nil
	}
	var ifNoneMatch string
	if err == nil && secret != nil {
		if ownershipErr := checkOwnedSecret(cert, secret); ownershipErr != nil {
			previousStatus := cloneCertificateStatus(cert.Status)
			r.setStatus(cert, PhaseFailed, ownershipErr.Error(),
				condition(ConditionAccepted, ConditionTrue, "Accepted", "spec accepted", r.Now()),
				condition(ConditionSecretSynced, ConditionFalse, "SecretOwnershipConflict", ownershipErr.Error(), r.Now()),
				condition(ConditionReady, ConditionFalse, "SecretOwnershipConflict", ownershipErr.Error(), r.Now()),
			)
			if result, ok, changed := r.updateStatus(ctx, cert, previousStatus); !ok {
				return result, nil
			} else if changed {
				r.emit(ctx, cert, "Warning", "SecretOwnershipConflict", ownershipErr.Error())
			}
			r.Metrics.IncReconcile("ownership_conflict")
			r.Metrics.IncSecretSync("ownership_conflict")
			return reconcileResult("ownership_conflict", 0), nil
		}
		if ownerReferences := managedSecretOwnerReferences(cert); !equalOwnerReferenceMultiset(secret.Metadata.OwnerReferences, ownerReferences) {
			if patchErr := r.Kube.SetSecretOwnerReferences(ctx, secret, ownerReferences); patchErr != nil {
				r.failTransient(ctx, cert, "SecretOwnerReferenceMigrationFailed", patchErr.Error())
				r.Metrics.IncReconcile("owner_reference_migration_failed")
				r.Metrics.IncSecretSync("metadata_migration_failed")
				return failureResult("owner_reference_migration_failed", r.Backoff), nil
			}
			secret.Metadata.OwnerReferences = ownerReferences
			if len(ownerReferences) > 0 {
				r.emit(ctx, cert, "Normal", "SecretOwnerReferenceAdded", "managed Secret owner reference added for Delete policy")
			} else {
				r.emit(ctx, cert, "Normal", "SecretOwnerReferenceRemoved", "managed Secret owner reference removed for Retain policy")
			}
			r.Metrics.IncSecretSync("metadata_migrated")
		}
		ifNoneMatch = secret.Metadata.Annotations[AnnotationMaterialETag]
	}

	criteria := certhubclient.CertificateCriteria{
		Domains: normalized.Domains,
		KeyType: normalized.KeyType,
		Issuer:  normalized.Issuer,
	}
	materialValue, meta, err := r.Backend.GetTLSMaterial(ctx, criteria, certhubclient.RequestOptions{
		IfNoneMatch: ifNoneMatch,
		RequestID:   r.NewRequestID(cert),
	})
	if err == nil {
		r.Metrics.IncBackend("ok")
		if materialValue == nil && meta.StatusCode == http.StatusNoContent {
			previousStatus := cloneCertificateStatus(cert.Status)
			r.markReady(cert, normalized.Domains, "", "Secret current")
			if result, ok, changed := r.updateStatus(ctx, cert, previousStatus); !ok {
				return result, nil
			} else if changed {
				r.emit(ctx, cert, "Normal", "CertificateReady", "Certificate material is ready")
			}
			r.Metrics.IncReconcile("current")
			r.Metrics.IncSecretSync("current")
			return backendResult("current", "ok", r.ResyncInterval), nil
		}
		if materialValue == nil {
			r.failTransient(ctx, cert, "BackendUnavailable", "Certhub returned empty TLS material")
			r.Metrics.IncReconcile("empty_material")
			return backendFailureResult("empty_material", "ok", r.Backoff), nil
		}
		if err := r.writeTLSSecret(ctx, cert, materialValue); err != nil {
			if result, ok := r.retryRead(err); ok {
				return result, nil
			}
			r.failTransient(ctx, cert, "SecretWriteFailed", err.Error())
			r.Metrics.IncReconcile("secret_write_failed")
			r.Metrics.IncSecretSync("write_failed")
			return failureResult("secret_write_failed", r.Backoff), nil
		}
		previousStatus := cloneCertificateStatus(cert.Status)
		r.markReady(cert, normalized.Domains, materialValue.CertificateID, "Secret synced")
		cert.Status.NotBefore = materialValue.NotBefore.Format(time.RFC3339)
		cert.Status.NotAfter = materialValue.NotAfter.Format(time.RFC3339)
		cert.Status.RenewalTime = materialValue.NotAfter.Add(-30 * 24 * time.Hour).Format(time.RFC3339)
		if result, ok, _ := r.updateStatus(ctx, cert, previousStatus); !ok {
			return result, nil
		}
		r.emit(ctx, cert, "Normal", "CertificateReady", "Certificate material is ready")
		r.emit(ctx, cert, "Normal", "SecretSynced", "TLS Secret synced")
		r.Metrics.IncReconcile("synced")
		r.Metrics.IncSecretSync("synced")
		return backendResult("synced", "ok", r.ResyncInterval), nil
	}

	return r.handleBackendError(ctx, cert, criteria, normalized.Domains, meta, err)
}

func (r *Reconciler) reconcileDelete(ctx context.Context, cert *CerthubCertificate) (Result, error) {
	if !slices.Contains(cert.Metadata.Finalizers, Finalizer) {
		r.Metrics.IncReconcile("deleted")
		r.Metrics.ClearCertificateConditions(cert.Metadata.Namespace, cert.Metadata.Name)
		return reconcileResult("deleted", 0), nil
	}

	secret, err := r.Kube.GetSecret(ctx, cert.Metadata.Namespace, cert.Spec.SecretName)
	if err != nil && !stderrors.Is(err, ErrNotFound) {
		if result, ok := r.retryRead(err); ok {
			return result, nil
		}
		r.failTransient(ctx, cert, "SecretReadFailed", err.Error())
		r.Metrics.IncReconcile("secret_read_failed")
		return failureResult("secret_read_failed", r.Backoff), nil
	}
	if err == nil && secret != nil {
		if ownershipErr := checkOwnedSecret(cert, secret); ownershipErr != nil {
			if secretReferencesCertificate(cert, secret) {
				r.emit(ctx, cert, "Warning", "SecretOwnershipConflict", ownershipErr.Error())
				r.Metrics.IncReconcile("ownership_conflict")
				return failureResult("ownership_conflict", r.Backoff), nil
			}
			// This Certificate never wrote the Secret, so it has nothing to
			// clean up. Leave the Secret unchanged and release the finalizer.
			r.emit(ctx, cert, "Normal", "SecretNotOwned", "target Secret is not owned by this CerthubCertificate; left unchanged")
			secret = nil
		}
	}

	if SecretDeletionPolicy(cert.Spec) == PolicyDelete {
		if err == nil && secret != nil {
			if deleteErr := r.Kube.DeleteSecret(ctx, cert.Metadata.Namespace, cert.Spec.SecretName, secret); stderrors.Is(deleteErr, ErrDeletionPending) {
				r.Metrics.IncReconcile("delete_pending")
				return failureResult("delete_pending", r.Backoff), nil
			} else if deleteErr != nil && !stderrors.Is(deleteErr, ErrNotFound) {
				if result, ok := r.retryRead(deleteErr); ok {
					return result, nil
				}
				r.failTransient(ctx, cert, "SecretDeleteFailed", deleteErr.Error())
				r.Metrics.IncReconcile("delete_failed")
				return failureResult("delete_failed", r.Backoff), nil
			}
			r.emit(ctx, cert, "Normal", "SecretDeleted", "owned TLS Secret deleted")
		}
	} else {
		if err == nil && secret != nil && len(secret.Metadata.OwnerReferences) > 0 {
			if cleanupErr := r.Kube.SetSecretOwnerReferences(ctx, secret, []OwnerReference{}); cleanupErr != nil {
				r.failTransient(ctx, cert, "SecretOwnerReferenceCleanupFailed", cleanupErr.Error())
				r.Metrics.IncReconcile("owner_reference_cleanup_failed")
				return failureResult("owner_reference_cleanup_failed", r.Backoff), nil
			}
			secret.Metadata.OwnerReferences = nil
			r.emit(ctx, cert, "Normal", "SecretRetained", "Secret owner reference removed before Certificate deletion")
		}
	}
	next := removeFinalizer(cert.Metadata.Finalizers, Finalizer)
	if err := r.Kube.UpdateFinalizers(ctx, cert, next); err != nil {
		r.Metrics.IncReconcile("finalizer_failed")
		return failureResult("finalizer_failed", r.Backoff), err
	}
	cert.Metadata.Finalizers = next
	r.Metrics.IncReconcile("deleted")
	r.Metrics.ClearCertificateConditions(cert.Metadata.Namespace, cert.Metadata.Name)
	return reconcileResult("deleted", 0), nil
}

func removeFinalizer(finalizers []string, remove string) []string {
	next := make([]string, 0, len(finalizers))
	for _, finalizer := range finalizers {
		if finalizer != remove {
			next = append(next, finalizer)
		}
	}
	return next
}

// retryRequest returns the requeue for the next try of a request that failed
// for a moment. After the last try ok is false, and the reconcile fails.
func (r *Reconciler) retryRequest(code string, retryAfter time.Duration) (result Result, ok bool) {
	delay := netretry.Backoff(r.RetryPolicy, r.attempt, retryAfter)
	if delay <= 0 {
		return Result{}, false
	}
	r.Metrics.IncReconcile("request_retry")
	return Result{Result: "request_retry", BackendCode: code, RequeueAfter: delay, RetryRequest: true}, true
}

func (r *Reconciler) retryRead(err error) (result Result, ok bool) {
	var transient *transientReadError
	if !stderrors.As(err, &transient) {
		return Result{}, false
	}
	return r.retryRequest("", transient.retryAfter)
}

// retryBackend applies the rules of netretry.Client to a failed Certhub
// request. Both Certhub requests are safe to send again.
func (r *Reconciler) retryBackend(ctx context.Context, code string, meta certhubclient.ResponseMeta, err error) (result Result, ok bool) {
	transient := netretry.IsTransientForContext(ctx, err)
	if meta.StatusCode != 0 {
		transient = netretry.RetryableStatus(meta.StatusCode)
	}
	if !transient {
		return Result{}, false
	}
	seconds, _ := meta.RetryAfterSeconds()
	return r.retryRequest(code, time.Duration(seconds)*time.Second)
}

func (r *Reconciler) handleBackendError(ctx context.Context, cert *CerthubCertificate, criteria certhubclient.CertificateCriteria, domains []string, meta certhubclient.ResponseMeta, err error) (Result, error) {
	var apiErr *certerrors.APIError
	if !stderrors.As(err, &apiErr) {
		r.Metrics.IncBackend("transport")
		if result, ok := r.retryBackend(ctx, "transport", meta, err); ok {
			return result, nil
		}
		if r.failTransient(ctx, cert, "BackendUnavailable", err.Error()) {
			r.emit(ctx, cert, "Warning", "BackendUnavailable", "Certhub request failed")
		}
		r.Metrics.IncReconcile("backend_unavailable")
		return backendFailureResult("backend_unavailable", "transport", r.Backoff), nil
	}
	code := apiErr.Envelope.Code
	r.Metrics.IncBackend(code)
	if result, ok := r.retryBackend(ctx, code, meta, err); ok {
		return result, nil
	}
	switch code {
	case certerrors.CodeCertificateNotFound:
		if wait := r.creations.take(cert.Metadata.Namespace, r.Now()); wait > 0 {
			return r.delayCreation(ctx, cert, code, wait), nil
		}
		response, meta, ensureErr := r.Backend.EnsureCertificate(ctx, criteria, certhubclient.RequestOptions{RequestID: r.NewRequestID(cert)})
		if ensureErr != nil {
			r.creations.giveBack(cert.Metadata.Namespace)
			var ensureAPIErr *certerrors.APIError
			if stderrors.As(ensureErr, &ensureAPIErr) && ensureAPIErr.Envelope.Code == certerrors.CodeCertificateNotFound {
				r.failTransient(ctx, cert, "BackendUnavailable", "Certhub did not accept certificate creation")
				return backendFailureResult("backend_unavailable", code, r.Backoff), nil
			}
			return r.handleBackendError(ctx, cert, criteria, domains, meta, ensureErr)
		}
		certificateID := ""
		if response != nil {
			certificateID = response.Certificate.ID
		}
		previousStatus := cloneCertificateStatus(cert.Status)
		cert.Status.CertificateID = certificateID
		r.setStatus(cert, PhaseIssuing, "Certificate creation requested",
			condition(ConditionAccepted, ConditionTrue, "Accepted", "spec accepted", r.Now()),
			condition(ConditionReady, ConditionFalse, "Issuing", "Certificate creation requested", r.Now()),
			condition(ConditionSecretSynced, ConditionFalse, "PendingMaterial", "TLS material is not ready", r.Now()),
		)
		cert.Status.ObservedDomains = append([]string(nil), domains...)
		if result, ok, _ := r.updateStatus(ctx, cert, previousStatus); !ok {
			return result, nil
		}
		r.emit(ctx, cert, "Normal", "CertificateCreated", "Certhub certificate creation requested")
		if delay, ok := meta.RetryAfterSeconds(); ok {
			return pendingResult("certificate_created", code, time.Duration(delay)*time.Second), nil
		}
		return pendingResult("certificate_created", code, r.Backoff), nil
	case certerrors.CodeCertificateNotReady, certerrors.CodeCertificateExpired:
		previousStatus := cloneCertificateStatus(cert.Status)
		r.setStatus(cert, PhaseIssuing, "Certificate material is not ready",
			condition(ConditionAccepted, ConditionTrue, "Accepted", "spec accepted", r.Now()),
			condition(ConditionReady, ConditionFalse, "PendingMaterial", "Certificate material is not ready", r.Now()),
			condition(ConditionSecretSynced, ConditionFalse, "PendingMaterial", "TLS material is not ready", r.Now()),
		)
		if result, ok, changed := r.updateStatus(ctx, cert, previousStatus); !ok {
			return result, nil
		} else if changed {
			r.emit(ctx, cert, "Normal", "CertificatePending", "Certificate material is not ready")
		}
		return pendingResult("pending_material", code, retryDelay(apiErr, r.Backoff)), nil
	case certerrors.CodeCertificateIssuanceFailed:
		previousStatus := cloneCertificateStatus(cert.Status)
		r.setStatus(cert, PhaseFailed, Sanitize(apiErr.Envelope.Message),
			condition(ConditionIssuanceFailed, ConditionTrue, "IssuanceFailed", apiErr.Envelope.Message, r.Now()),
			condition(ConditionReady, ConditionFalse, "IssuanceFailed", apiErr.Envelope.Message, r.Now()),
		)
		if result, ok, changed := r.updateStatus(ctx, cert, previousStatus); !ok {
			return result, nil
		} else if changed {
			r.emit(ctx, cert, "Warning", "IssuanceFailed", apiErr.Envelope.Message)
		}
		return backendResult("issuance_failed", code, 0), nil
	case certerrors.CodeCertificateRevoked, certerrors.CodeCertificateNoActiveVersion:
		resultReason := "certificate_revoked"
		if code == certerrors.CodeCertificateNoActiveVersion {
			resultReason = "certificate_no_active_version"
		}
		previousStatus := cloneCertificateStatus(cert.Status)
		r.setStatus(cert, PhaseFailed, Sanitize(apiErr.Envelope.Message),
			condition(ConditionCertificateRevoked, ConditionTrue, "CertificateRevoked", apiErr.Envelope.Message, r.Now()),
			condition(ConditionReady, ConditionFalse, "CertificateRevoked", apiErr.Envelope.Message, r.Now()),
		)
		if result, ok, changed := r.updateStatus(ctx, cert, previousStatus); !ok {
			return result, nil
		} else if changed {
			r.emit(ctx, cert, "Warning", "CertificateRevoked", apiErr.Envelope.Message)
		}
		return backendResult(resultReason, code, 0), nil
	case certerrors.CodeDomainNotAuthorized, certerrors.CodeIssuerNotAuthorized, certerrors.CodeApplicationSourceIPDenied, certerrors.CodeApplicationTokenRequired, certerrors.CodeInvalidToken:
		message := "Certhub Application is not authorized for this certificate"
		switch code {
		case certerrors.CodeApplicationSourceIPDenied:
			message = "operator source IP is outside the Certhub Application trusted source CIDRs"
		case certerrors.CodeIssuerNotAuthorized:
			message = "the issuer is not on the Certhub Application issuer allowlist"
		}
		previousStatus := cloneCertificateStatus(cert.Status)
		r.setStatus(cert, PhaseFailed, message,
			condition(ConditionAuthorizationFailed, ConditionTrue, "AuthorizationFailed", message, r.Now()),
			condition(ConditionReady, ConditionFalse, "AuthorizationFailed", message, r.Now()),
		)
		if result, ok, changed := r.updateStatus(ctx, cert, previousStatus); !ok {
			return result, nil
		} else if changed {
			r.emit(ctx, cert, "Warning", "AuthorizationFailed", message)
		}
		return backendResult("authorization_failed", code, 0), nil
	default:
		if r.failTransient(ctx, cert, backendReason(code), apiErr.Envelope.Message) {
			r.emit(ctx, cert, "Warning", "BackendUnavailable", apiErr.Envelope.Message)
		}
		if seconds, ok := apiErr.RetryAfterSeconds(); ok && apiErr.Envelope.Retryable {
			return pendingResult("backend_error", code, time.Duration(seconds)*time.Second), nil
		}
		return backendFailureResult("backend_error", code, r.Backoff), nil
	}
}

// delayCreation keeps the Certificate pending until its namespace may create
// the next certificate in Certhub.
func (r *Reconciler) delayCreation(ctx context.Context, cert *CerthubCertificate, code string, wait time.Duration) Result {
	message := "too many new Certhub certificates in this namespace; the operator creates this one later"
	previousStatus := cloneCertificateStatus(cert.Status)
	r.setStatus(cert, PhasePending, message,
		condition(ConditionAccepted, ConditionTrue, "Accepted", "spec accepted", r.Now()),
		condition(ConditionReady, ConditionFalse, "CreationRateLimited", message, r.Now()),
		condition(ConditionSecretSynced, ConditionFalse, "PendingMaterial", "TLS material is not ready", r.Now()),
	)
	result, ok, changed := r.updateStatus(ctx, cert, previousStatus)
	if !ok {
		return result
	}
	if changed {
		r.emit(ctx, cert, "Warning", "CertificatePending", message)
	}
	r.Metrics.IncReconcile("creation_rate_limited")
	return pendingResult("creation_rate_limited", code, wait)
}

func retryDelay(apiErr *certerrors.APIError, fallback time.Duration) time.Duration {
	if seconds, ok := apiErr.RetryAfterSeconds(); ok {
		return time.Duration(seconds) * time.Second
	}
	return fallback
}

func backendReason(code string) string {
	if code == "" {
		return "BackendUnavailable"
	}
	return code
}

func (r *Reconciler) writeTLSSecret(ctx context.Context, cert *CerthubCertificate, value *material.TLSMaterial) error {
	secret := &Secret{
		Metadata: Metadata{
			Name:      cert.Spec.SecretName,
			Namespace: cert.Metadata.Namespace,
			UID:       "",
			Labels: map[string]string{
				LabelManagedBy:       ManagedByValue,
				LabelCertificateName: cert.Metadata.Name,
			},
			Annotations: map[string]string{
				AnnotationCertificateID:     value.CertificateID,
				AnnotationFingerprintSHA256: value.FingerprintSHA256,
				AnnotationMaterialETag:      value.MaterialETag,
				AnnotationNotAfter:          value.NotAfter.Format(time.RFC3339),
				AnnotationOwnerUID:          cert.Metadata.UID,
			},
			OwnerReferences: managedSecretOwnerReferences(cert),
		},
		Type: SecretTypeTLS,
		Data: map[string][]byte{
			"tls.crt": []byte(value.FullchainPEM),
			"tls.key": []byte(value.PrivateKeyPEM),
		},
	}
	return r.Kube.CreateOrUpdateSecret(ctx, secret)
}

// secretReferencesCertificate reports whether the Secret carries an ownership
// marker of this Certificate: the owner-UID annotation or an owner reference
// with the Certificate UID. Only the operator writes these markers for this
// Certificate, so a Secret without them was never written for it. A Secret
// with a marker that fails another ownership check can still hold material of
// this Certificate.
func secretReferencesCertificate(cert *CerthubCertificate, secret *Secret) bool {
	uid := cert.Metadata.UID
	if uid == "" {
		return true
	}
	if secret.Metadata.Annotations[AnnotationOwnerUID] == uid {
		return true
	}
	for _, ref := range secret.Metadata.OwnerReferences {
		if ref.UID == uid {
			return true
		}
	}
	return false
}

func checkOwnedSecret(cert *CerthubCertificate, secret *Secret) error {
	return checkSecretOwnership(secret, cert.Metadata.Namespace, cert.Spec.SecretName, cert.Metadata.Name, cert.Metadata.UID)
}

func checkWritableExistingSecret(existing, desired *Secret) error {
	if existing == nil || desired == nil {
		return stderrors.New("target Secret ownership cannot be verified")
	}
	ownerUID := desired.Metadata.Annotations[AnnotationOwnerUID]
	certName := desired.Metadata.Labels[LabelCertificateName]
	return checkSecretOwnership(existing, desired.Metadata.Namespace, desired.Metadata.Name, certName, ownerUID)
}

func checkSecretOwnership(secret *Secret, namespace, secretName, certName, certUID string) error {
	if secret.Metadata.Namespace != namespace {
		return stderrors.New("target Secret is outside the CerthubCertificate namespace")
	}
	if secret.Metadata.Name != secretName {
		return stderrors.New("target Secret name does not match spec.secretName")
	}
	if secret.Type != SecretTypeTLS {
		return stderrors.New("target Secret is not a Kubernetes TLS Secret")
	}
	if secret.Metadata.Annotations[AnnotationOwnerUID] != certUID {
		return stderrors.New("target Secret is not owned by this CerthubCertificate")
	}
	if secret.Metadata.Labels[LabelManagedBy] != ManagedByValue {
		return stderrors.New("target Secret is missing Certhub operator management label")
	}
	if secret.Metadata.Labels[LabelCertificateName] != certName {
		return stderrors.New("target Secret belongs to another CerthubCertificate")
	}
	if len(secret.Metadata.OwnerReferences) > 1 {
		return stderrors.New("target Secret has unexpected owner references")
	}
	for _, ref := range secret.Metadata.OwnerReferences {
		if ref != (OwnerReference{APIVersion: APIVersion, Kind: Kind, Name: certName, UID: certUID}) {
			return stderrors.New("target Secret owner reference does not match this CerthubCertificate")
		}
	}
	return nil
}

// managedSecretOwnerReferences returns the owner references that the managed
// Secret must carry for the current secretDeletionPolicy. Only Delete makes the
// Secret a garbage-collection dependent of the Certificate. Retain Secrets are
// tracked by the management labels and owner-UID annotation only, because
// foreground deletion would otherwise delete them before the operator can
// detach them.
func managedSecretOwnerReferences(cert *CerthubCertificate) []OwnerReference {
	if SecretDeletionPolicy(cert.Spec) == PolicyDelete {
		return []OwnerReference{certhubOwnerReference(cert)}
	}
	return []OwnerReference{}
}

func certhubOwnerReference(cert *CerthubCertificate) OwnerReference {
	return OwnerReference{
		APIVersion: APIVersion,
		Kind:       Kind,
		Name:       cert.Metadata.Name,
		UID:        cert.Metadata.UID,
	}
}

// readyFailureConditions are the terminal failure conditions that TLS material
// from Certhub disproves. A Ready Certificate reports each one that is present
// as False; one that was never set stays absent.
var readyFailureConditions = []struct {
	conditionType, reason, message string
}{
	{ConditionAuthorizationFailed, "Authorized", "Certhub Application is authorized for this certificate"},
	{ConditionIssuanceFailed, "Issued", "Certificate material is issued"},
	{ConditionCertificateRevoked, "ActiveVersionAvailable", "Certificate has an active version"},
}

func (r *Reconciler) markReady(cert *CerthubCertificate, domains []string, certificateID, message string) {
	if certificateID != "" {
		cert.Status.CertificateID = certificateID
	}
	conditions := []Condition{
		condition(ConditionAccepted, ConditionTrue, "Accepted", "spec accepted", r.Now()),
		condition(ConditionReady, ConditionTrue, "Ready", "Certificate material is ready", r.Now()),
		condition(ConditionSecretSynced, ConditionTrue, "SecretSynced", "TLS Secret is synced", r.Now()),
	}
	for _, failure := range readyFailureConditions {
		if slices.ContainsFunc(cert.Status.Conditions, func(existing Condition) bool { return existing.Type == failure.conditionType }) {
			conditions = append(conditions, condition(failure.conditionType, ConditionFalse, failure.reason, failure.message, r.Now()))
		}
	}
	r.setStatus(cert, PhaseReady, message, conditions...)
	cert.Status.ObservedDomains = append([]string(nil), domains...)
}

func (r *Reconciler) failTransient(ctx context.Context, cert *CerthubCertificate, reason, message string) bool {
	previousStatus := cloneCertificateStatus(cert.Status)
	r.setStatus(cert, PhasePending, Sanitize(message),
		condition(ConditionReady, ConditionFalse, reason, message, r.Now()),
		condition(ConditionSecretSynced, ConditionFalse, reason, message, r.Now()),
	)
	_, ok, changed := r.updateStatus(ctx, cert, previousStatus)
	return ok && changed
}

func (r *Reconciler) setStatus(cert *CerthubCertificate, phase, message string, conditions ...Condition) {
	cert.Status.ObservedGeneration = cert.Metadata.Generation
	cert.Status.Phase = phase
	cert.Status.Message = Sanitize(message)
	for _, next := range conditions {
		upsertCondition(&cert.Status, next)
	}
	if retryID := cert.Metadata.Annotations[AnnotationRetryID]; retryID != "" {
		marker := retryIDMarker(retryID)
		if marker != cert.Status.ObservedRetryID {
			cert.Status.ObservedRetryID = marker
		}
	}
}

func (r *Reconciler) updateStatus(ctx context.Context, cert *CerthubCertificate, previous CerthubCertificateStatus) (Result, bool, bool) {
	cert.Status.ObservedGeneration = cert.Metadata.Generation
	if reflect.DeepEqual(previous, cert.Status) {
		r.Metrics.SetCertificateConditions(cert)
		return Result{}, true, false
	}
	if err := r.Kube.UpdateStatus(ctx, cert); err != nil {
		r.Metrics.IncReconcile("status_update_failed")
		return failureResult("status_update_failed", r.Backoff), false, false
	}
	r.Metrics.SetCertificateConditions(cert)
	return Result{}, true, true
}

func cloneCertificateStatus(status CerthubCertificateStatus) CerthubCertificateStatus {
	status.ObservedDomains = append([]string(nil), status.ObservedDomains...)
	status.Conditions = append([]Condition(nil), status.Conditions...)
	return status
}

func retryIDMarker(value string) string {
	sum := sha256.Sum256([]byte(value))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func condition(conditionType, status, reason, message string, now time.Time) Condition {
	return Condition{
		Type:               conditionType,
		Status:             status,
		Reason:             reason,
		Message:            Sanitize(message),
		LastTransitionTime: now,
	}
}

func upsertCondition(status *CerthubCertificateStatus, next Condition) {
	for i := range status.Conditions {
		if status.Conditions[i].Type == next.Type {
			if status.Conditions[i].Status == next.Status {
				next.LastTransitionTime = status.Conditions[i].LastTransitionTime
			}
			status.Conditions[i] = next
			return
		}
	}
	status.Conditions = append(status.Conditions, next)
}

func (r *Reconciler) emit(ctx context.Context, cert *CerthubCertificate, eventType, reason, message string) {
	_ = r.Kube.EmitEvent(ctx, Event{
		Namespace: cert.Metadata.Namespace,
		Name:      cert.Metadata.Name,
		Type:      eventType,
		Reason:    reason,
		Message:   Sanitize(message),
	})
}
