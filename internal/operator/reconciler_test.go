package operator

import (
	"context"
	stderrors "errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/torob/certhub/pkg/certcriteria"
	"github.com/torob/certhub/pkg/certhubclient"
	certerrors "github.com/torob/certhub/pkg/errors"
	"github.com/torob/certhub/pkg/material"
)

const validOperatorToken = "cth_app_v1_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"

func TestValidateCertificateSpec(t *testing.T) {
	tests := []struct {
		name string
		spec CerthubCertificateSpec
	}{
		{name: "empty domains", spec: CerthubCertificateSpec{SecretName: "tls"}},
		{name: "bad secret name", spec: CerthubCertificateSpec{Domains: []string{"example.com"}, SecretName: "../tls"}},
		{name: "bad key type", spec: CerthubCertificateSpec{Domains: []string{"example.com"}, SecretName: "tls", KeyType: "ed25519"}},
		{name: "bad issuer", spec: CerthubCertificateSpec{Domains: []string{"example.com"}, SecretName: "tls", Issuer: "LE"}},
		{name: "bad policy", spec: CerthubCertificateSpec{Domains: []string{"example.com"}, SecretName: "tls", SecretDeletionPolicy: "Destroy"}},
		{name: "trimmed string", spec: CerthubCertificateSpec{Domains: []string{" example.com"}, SecretName: "tls"}},
		{name: "too many domains", spec: CerthubCertificateSpec{Domains: numberedDomains(certcriteria.MaxDomains + 1), SecretName: "tls"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ValidateCertificateSpec(tt.spec); err == nil {
				t.Fatalf("expected validation error")
			}
		})
	}
	normalized, err := ValidateCertificateSpec(CerthubCertificateSpec{
		Domains:    []string{"WWW.Example.COM", "*.example.com"},
		SecretName: "gateway-tls",
		KeyType:    "ecdsa-p384",
		Issuer:     "letsencrypt_production",
	})
	if err != nil {
		t.Fatalf("valid spec rejected: %v", err)
	}
	if !reflect.DeepEqual(normalized.Domains, []string{"*.example.com", "www.example.com"}) {
		t.Fatalf("domains not normalized: %#v", normalized.Domains)
	}
}

func numberedDomains(count int) []string {
	domains := make([]string, count)
	for i := range domains {
		domains[i] = fmt.Sprintf("host-%d.example.com", i)
	}
	return domains
}

// The server refuses more names, so the operator does not ask it.
func TestTooManyDomainsAreReportedWithoutBackendCall(t *testing.T) {
	kube := newFakeKube()
	backend := &fakeBackend{}
	cert := testCertificate()
	cert.Spec.Domains = numberedDomains(certcriteria.MaxDomains + 1)

	result, err := testReconciler(kube, backend).Reconcile(context.Background(), cert)
	if err != nil || result.Result != "invalid" {
		t.Fatalf("result = %#v, %v", result, err)
	}
	if len(backend.calls) != 0 {
		t.Fatalf("backend calls = %v", backend.calls)
	}
	accepted, _ := findCondition(cert.Status, ConditionAccepted)
	if cert.Status.Phase != PhaseFailed || accepted.Status != ConditionFalse || accepted.Message != "domains must contain at most 100 names" {
		t.Fatalf("status = %#v", cert.Status)
	}
}

func TestReadySyncWritesTLSSecret(t *testing.T) {
	kube := newFakeKube()
	backend := &fakeBackend{materials: []materialResponse{{value: testMaterial("etag-1"), meta: certhubclient.ResponseMeta{StatusCode: http.StatusOK}}}}
	reconciler := testReconciler(kube, backend)
	cert := testCertificate()

	result, err := reconciler.Reconcile(context.Background(), cert)
	if err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}
	if result.RequeueAfter != reconciler.ResyncInterval {
		t.Fatalf("unexpected requeue: %s", result.RequeueAfter)
	}
	secret := kube.secrets["ns/gateway-tls"]
	if secret == nil {
		t.Fatalf("secret was not written")
	}
	if secret.Type != SecretTypeTLS {
		t.Fatalf("secret type = %q", secret.Type)
	}
	if string(secret.Data["tls.crt"]) != "FULLCHAIN" || string(secret.Data["tls.key"]) != "PRIVATEKEY" {
		t.Fatalf("unexpected secret data: %#v", secret.Data)
	}
	if secret.Metadata.Annotations[AnnotationMaterialETag] != "etag-1" {
		t.Fatalf("missing material etag: %#v", secret.Metadata.Annotations)
	}
	if secret.Metadata.Annotations[AnnotationOwnerUID] != cert.Metadata.UID {
		t.Fatalf("missing owner uid: %#v", secret.Metadata.Annotations)
	}
	if secret.Metadata.Labels[LabelManagedBy] != ManagedByValue {
		t.Fatalf("missing managed label: %#v", secret.Metadata.Labels)
	}
	if len(secret.Metadata.OwnerReferences) != 0 {
		t.Fatalf("Retain Secret has owner reference that foreground deletion would garbage-collect: %#v", secret.Metadata.OwnerReferences)
	}
	if !slices.Contains(cert.Metadata.Finalizers, Finalizer) {
		t.Fatalf("cleanup finalizer not persisted: %#v", cert.Metadata.Finalizers)
	}
	if !reflect.DeepEqual(kube.operations, []string{"finalizer:add", "secret:write"}) {
		t.Fatalf("finalizer was not persisted before Secret ownership: %#v", kube.operations)
	}
	if cert.Status.Phase != PhaseReady || cert.Status.CertificateID != "cert-1" {
		t.Fatalf("unexpected status: %#v", cert.Status)
	}
	if !reflect.DeepEqual(backend.calls, []string{"GetTLSMaterial"}) {
		t.Fatalf("unexpected backend calls: %#v", backend.calls)
	}
}

func TestDeletePolicySyncWritesSecretWithOwnerReference(t *testing.T) {
	kube := newFakeKube()
	backend := &fakeBackend{materials: []materialResponse{{value: testMaterial("etag-delete"), meta: certhubclient.ResponseMeta{StatusCode: http.StatusOK}}}}
	reconciler := testReconciler(kube, backend)
	cert := testCertificate()
	cert.Spec.SecretDeletionPolicy = PolicyDelete

	if _, err := reconciler.Reconcile(context.Background(), cert); err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}
	secret := kube.secrets["ns/gateway-tls"]
	if secret == nil || !reflect.DeepEqual(secret.Metadata.OwnerReferences, []OwnerReference{certhubOwnerReference(cert)}) {
		t.Fatalf("Delete policy Secret owner reference = %#v", secret)
	}
	if !slices.Contains(cert.Metadata.Finalizers, Finalizer) {
		t.Fatalf("Delete policy finalizer not added: %#v", cert.Metadata.Finalizers)
	}
}

func TestNoContentMigratesOwnerlessSecretWithoutChangingMaterialOrIdentity(t *testing.T) {
	kube := newFakeKube()
	cert := testCertificate()
	cert.Spec.SecretDeletionPolicy = PolicyDelete
	old := ownedSecret(cert, "old-etag")
	old.Metadata.OwnerReferences = nil
	old.Metadata.UID = "secret-uid"
	old.Metadata.ResourceVersion = "rv-old"
	old.Metadata.Labels["extra"] = "preserved"
	old.Metadata.Annotations["extra"] = "preserved"
	old.Data["tls.crt"] = []byte("OLD")
	kube.secrets["ns/gateway-tls"] = old
	backend := &fakeBackend{materials: []materialResponse{{meta: certhubclient.ResponseMeta{StatusCode: http.StatusNoContent}}}}
	reconciler := testReconciler(kube, backend)

	result, err := reconciler.Reconcile(context.Background(), cert)
	if err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}
	if result.RequeueAfter != reconciler.ResyncInterval {
		t.Fatalf("unexpected requeue: %s", result.RequeueAfter)
	}
	if string(kube.secrets["ns/gateway-tls"].Data["tls.crt"]) != "OLD" {
		t.Fatalf("secret changed on 204")
	}
	if backend.ifNoneMatch != "old-etag" {
		t.Fatalf("If-None-Match = %q", backend.ifNoneMatch)
	}
	if kube.writeCount != 0 {
		t.Fatalf("unexpected secret write")
	}
	migrated := kube.secrets["ns/gateway-tls"]
	if kube.clearOwnerReferencesCount != 1 || !reflect.DeepEqual(migrated.Metadata.OwnerReferences, []OwnerReference{certhubOwnerReference(cert)}) {
		t.Fatalf("owner reference was not added: %#v", migrated.Metadata.OwnerReferences)
	}
	if migrated.Metadata.UID != "secret-uid" || migrated.Metadata.ResourceVersion != "rv-old" || migrated.Type != SecretTypeTLS || migrated.Metadata.Labels["extra"] != "preserved" || migrated.Metadata.Annotations["extra"] != "preserved" {
		t.Fatalf("metadata-only migration changed the Secret: %#v", migrated)
	}
	if !reflect.DeepEqual(kube.operations, []string{"finalizer:add", "owner:set"}) {
		t.Fatalf("owner reference attached before finalizer: %#v", kube.operations)
	}
}

func TestOmittedKeyTypeSendsDefaultToCerthub(t *testing.T) {
	backend := &fakeBackend{
		materials: []materialResponse{{err: apiError(http.StatusNotFound, certerrors.CodeCertificateNotFound, false, nil)}},
		ensures:   []ensureResponse{{value: &certhubclient.CertificateResponse{}, meta: certhubclient.ResponseMeta{StatusCode: http.StatusAccepted}}},
	}
	cert := testCertificate()
	cert.Spec.KeyType = ""

	if _, err := testReconciler(newFakeKube(), backend).Reconcile(context.Background(), cert); err != nil {
		t.Fatal(err)
	}
	if len(backend.criteria) != 2 {
		t.Fatalf("backend calls = %v", backend.calls)
	}
	for i, criteria := range backend.criteria {
		if criteria.KeyType != "ecdsa-p384" {
			t.Fatalf("%s key type = %q, want ecdsa-p384", backend.calls[i], criteria.KeyType)
		}
	}
	if cert.Spec.KeyType != "" {
		t.Fatalf("the operator changed the spec: keyType = %q", cert.Spec.KeyType)
	}
}

func TestNotFoundEnsuresCertificateOnlyOnce(t *testing.T) {
	kube := newFakeKube()
	backend := &fakeBackend{
		materials: []materialResponse{{err: apiError(http.StatusNotFound, certerrors.CodeCertificateNotFound, false, nil)}},
		ensures: []ensureResponse{{
			value: &certhubclient.CertificateResponse{Certificate: certhubclient.Certificate{ID: "cert-created"}},
			meta:  certhubclient.ResponseMeta{StatusCode: http.StatusAccepted, HeaderRetryAfterSeconds: ptr(11)},
		}},
	}
	reconciler := testReconciler(kube, backend)
	cert := testCertificate()

	result, err := reconciler.Reconcile(context.Background(), cert)
	if err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}
	if result.RequeueAfter != 11*time.Second {
		t.Fatalf("unexpected requeue: %s", result.RequeueAfter)
	}
	if !reflect.DeepEqual(backend.calls, []string{"GetTLSMaterial", "EnsureCertificate"}) {
		t.Fatalf("unexpected backend calls: %#v", backend.calls)
	}
	if cert.Status.CertificateID != "cert-created" || cert.Status.Phase != PhaseIssuing {
		t.Fatalf("unexpected status: %#v", cert.Status)
	}
	if kube.writeCount != 0 {
		t.Fatalf("secret should not be written while material is absent")
	}
}

func TestAuthorizationDeniedSetsConditionAndPreservesSecret(t *testing.T) {
	kube := newFakeKube()
	kube.secrets["ns/gateway-tls"] = ownedSecret(testCertificate(), "old")
	backend := &fakeBackend{
		materials: []materialResponse{{err: apiError(http.StatusForbidden, certerrors.CodeApplicationSourceIPDenied, false, nil)}},
	}
	reconciler := testReconciler(kube, backend)
	cert := testCertificate()

	result, err := reconciler.Reconcile(context.Background(), cert)
	if err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}
	if result.RequeueAfter != 0 {
		t.Fatalf("authorization failure should not aggressively requeue: %s", result.RequeueAfter)
	}
	if cert.Status.Phase != PhaseFailed || !hasCondition(cert.Status, ConditionAuthorizationFailed, ConditionTrue) {
		t.Fatalf("authorization condition missing: %#v", cert.Status)
	}
	if kube.writeCount != 0 || kube.deleteCount != 0 {
		t.Fatalf("secret was mutated on auth failure")
	}
	if strings.Contains(strings.Join(eventMessages(kube.events), "\n"), "cth_app_v1_") {
		t.Fatalf("event leaked token: %#v", kube.events)
	}
}

func TestTerminalBackendMessageIsSanitized(t *testing.T) {
	kube := newFakeKube()
	backend := &fakeBackend{
		materials: []materialResponse{{err: apiError(http.StatusConflict, certerrors.CodeCertificateIssuanceFailed, false, nil)}},
	}
	reconciler := testReconciler(kube, backend)
	cert := testCertificate()

	if _, err := reconciler.Reconcile(context.Background(), cert); err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}
	combined := cert.Status.Message + "\n" + strings.Join(eventMessages(kube.events), "\n")
	if strings.Contains(combined, "cth_app_v1_") {
		t.Fatalf("status/event leaked token: %q", combined)
	}
	if !strings.Contains(combined, "[REDACTED_TOKEN]") {
		t.Fatalf("expected redacted message, got %q", combined)
	}
	if kube.writeCount != 0 {
		t.Fatalf("secret should not be written on terminal backend failure")
	}
}

func TestSanitizeRedactsCommonSecretCarriers(t *testing.T) {
	input := `https://user:secret@example.com token=abc password: hunter2 client_secret=s3cr3t api_key: ak key=plain Cookie: session=COOKIESECRET; csrftoken=CSRFSECRET {"data":{"tls.key":"BASE64KEY","tls.crt":"BASE64CRT"},"stringData":{"token":"STRINGTOKEN"},"private_key_pem":"-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----"}`
	got := Sanitize(input)
	for _, leak := range []string{"user:secret", "abc", "hunter2", "s3cr3t", "api_key: ak", "key=plain", "COOKIESECRET", "CSRFSECRET", "BASE64KEY", "BASE64CRT", "STRINGTOKEN", `"tls.key"`, "PRIVATE KEY", "SECRET"} {
		if strings.Contains(got, leak) {
			t.Fatalf("Sanitize leaked %q in %q", leak, got)
		}
	}
	for _, marker := range []string{"[REDACTED]", "[REDACTED]@"} {
		if !strings.Contains(got, marker) {
			t.Fatalf("Sanitize missing marker %q in %q", marker, got)
		}
	}
}

func TestUnownedSecretRefusalAvoidsBackendAndWrite(t *testing.T) {
	kube := newFakeKube()
	secret := ownedSecret(testCertificate(), "old")
	secret.Metadata.Annotations[AnnotationOwnerUID] = "other-uid"
	kube.secrets["ns/gateway-tls"] = secret
	backend := &fakeBackend{}
	reconciler := testReconciler(kube, backend)
	cert := testCertificate()

	result, err := reconciler.Reconcile(context.Background(), cert)
	if err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}
	if result.RequeueAfter != 0 {
		t.Fatalf("unexpected requeue: %s", result.RequeueAfter)
	}
	if len(backend.calls) != 0 {
		t.Fatalf("backend should not be called for unowned target Secret: %#v", backend.calls)
	}
	if kube.writeCount != 0 || cert.Status.Phase != PhaseFailed {
		t.Fatalf("unexpected mutation/status: writes=%d status=%#v", kube.writeCount, cert.Status)
	}
}

func TestForeignOwnerReferenceRefusesSecret(t *testing.T) {
	kube := newFakeKube()
	secret := ownedSecret(testCertificate(), "old")
	secret.Metadata.OwnerReferences = []OwnerReference{{
		APIVersion: "apps/v1",
		Kind:       "Deployment",
		Name:       "gateway",
		UID:        "deployment-uid",
	}}
	kube.secrets["ns/gateway-tls"] = secret
	backend := &fakeBackend{}
	reconciler := testReconciler(kube, backend)
	cert := testCertificate()

	if _, err := reconciler.Reconcile(context.Background(), cert); err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}
	if len(backend.calls) != 0 || kube.writeCount != 0 {
		t.Fatalf("foreign-owned secret was used: calls=%#v writes=%d", backend.calls, kube.writeCount)
	}
	if kube.clearOwnerReferencesCount != 0 {
		t.Fatalf("foreign-owned Secret owner references were modified")
	}
	if cert.Status.Phase != PhaseFailed {
		t.Fatalf("expected failed status, got %#v", cert.Status)
	}
}

func TestOwnerReferenceCleanupFailurePreservesRetainFinalizer(t *testing.T) {
	kube := newFakeKube()
	cert := testCertificate()
	cert.Metadata.Finalizers = []string{Finalizer}
	now := time.Now().UTC()
	cert.Metadata.DeletionTimestamp = &now
	secret := ownedSecret(cert, "old")
	secret.Metadata.OwnerReferences = []OwnerReference{certhubOwnerReference(cert)}
	kube.secrets["ns/gateway-tls"] = secret
	kube.clearOwnerReferencesErr = stderrors.New("conflict")
	backend := &fakeBackend{}
	reconciler := testReconciler(kube, backend)

	result, err := reconciler.Reconcile(context.Background(), cert)
	if err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}
	if result.RequeueAfter != reconciler.Backoff || result.Result != "owner_reference_cleanup_failed" {
		t.Fatalf("unexpected cleanup failure result: %#v", result)
	}
	if !slices.Contains(cert.Metadata.Finalizers, Finalizer) {
		t.Fatalf("Retain finalizer was removed before owner-reference cleanup")
	}
	if len(backend.calls) != 0 {
		t.Fatalf("backend called after metadata migration failure: %#v", backend.calls)
	}
}

func TestOwnerReferenceMigrationFailurePreservesFinalizerAndSecret(t *testing.T) {
	kube := newFakeKube()
	cert := testCertificate()
	cert.Spec.SecretDeletionPolicy = PolicyDelete
	secret := ownedSecret(cert, "old")
	secret.Metadata.OwnerReferences = nil
	secret.Metadata.UID = "stable-uid"
	secret.Data["tls.crt"] = []byte("UNCHANGED")
	kube.secrets["ns/gateway-tls"] = secret
	kube.clearOwnerReferencesErr = stderrors.New("patch denied")
	reconciler := testReconciler(kube, &fakeBackend{})

	result, err := reconciler.Reconcile(context.Background(), cert)
	if err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}
	if result.Result != "owner_reference_migration_failed" || result.RequeueAfter != reconciler.Backoff {
		t.Fatalf("unexpected migration failure result: %#v", result)
	}
	if !slices.Contains(cert.Metadata.Finalizers, Finalizer) || len(secret.Metadata.OwnerReferences) != 0 || secret.Metadata.UID != "stable-uid" || string(secret.Data["tls.crt"]) != "UNCHANGED" {
		t.Fatalf("failed migration changed protected state: cert=%#v secret=%#v", cert.Metadata, secret)
	}
	if len(reconciler.Backend.(*fakeBackend).calls) != 0 {
		t.Fatalf("backend called after migration failure")
	}

	kube.clearOwnerReferencesErr = nil
	reconciler.Backend = &fakeBackend{materials: []materialResponse{{meta: certhubclient.ResponseMeta{StatusCode: http.StatusNoContent}}}}
	result, err = reconciler.Reconcile(context.Background(), cert)
	if err != nil || result.Result != "current" {
		t.Fatalf("migration did not recover after permission restore: result=%#v err=%v", result, err)
	}
	if !reflect.DeepEqual(secret.Metadata.OwnerReferences, []OwnerReference{certhubOwnerReference(cert)}) || secret.Metadata.UID != "stable-uid" || string(secret.Data["tls.crt"]) != "UNCHANGED" {
		t.Fatalf("recovered migration changed Secret identity/material: %#v", secret)
	}
}

func TestFinalizerFailurePreventsSecretOwnership(t *testing.T) {
	kube := newFakeKube()
	kube.finalizerErr = stderrors.New("finalizer denied")
	backend := &fakeBackend{}
	reconciler := testReconciler(kube, backend)
	cert := testCertificate()
	cert.Spec.SecretDeletionPolicy = PolicyDelete
	secret := ownedSecret(cert, "old")
	secret.Metadata.OwnerReferences = nil
	secret.Metadata.UID = "stable-uid"
	kube.secrets["ns/gateway-tls"] = secret

	result, err := reconciler.Reconcile(context.Background(), cert)
	if err == nil || result.Result != "finalizer_failed" {
		t.Fatalf("unexpected finalizer failure: result=%#v err=%v", result, err)
	}
	if kube.writeCount != 0 || kube.clearOwnerReferencesCount != 0 || len(backend.calls) != 0 {
		t.Fatalf("work continued without durable finalizer: operations=%#v backend=%#v", kube.operations, backend.calls)
	}
	if len(secret.Metadata.OwnerReferences) != 0 || secret.Metadata.UID != "stable-uid" {
		t.Fatalf("ownerless Secret changed while finalizer patch was denied: %#v", secret.Metadata)
	}
}

func TestSecretWriteFailurePreservesFinalizer(t *testing.T) {
	kube := newFakeKube()
	kube.writeErr = stderrors.New("secret write denied")
	backend := &fakeBackend{materials: []materialResponse{{value: testMaterial("etag"), meta: certhubclient.ResponseMeta{StatusCode: http.StatusOK}}}}
	reconciler := testReconciler(kube, backend)
	cert := testCertificate()

	result, err := reconciler.Reconcile(context.Background(), cert)
	if err != nil || result.Result != "secret_write_failed" {
		t.Fatalf("unexpected Secret failure: result=%#v err=%v", result, err)
	}
	if !slices.Contains(cert.Metadata.Finalizers, Finalizer) || kube.secrets["ns/gateway-tls"] != nil {
		t.Fatalf("Secret failure lost protection: cert=%#v secrets=%#v", cert.Metadata, kube.secrets)
	}
}

func TestDeletionPolicyTransitionsReconcileFinalizer(t *testing.T) {
	t.Run("Retain to Delete adds finalizer and owner reference", func(t *testing.T) {
		kube := newFakeKube()
		cert := testCertificate()
		retained := ownedSecret(cert, "old")
		retained.Metadata.UID = "stable-uid"
		cert.Spec.SecretDeletionPolicy = PolicyDelete
		kube.secrets["ns/gateway-tls"] = retained
		reconciler := testReconciler(kube, &fakeBackend{materials: []materialResponse{{meta: certhubclient.ResponseMeta{StatusCode: http.StatusNoContent}}}})

		if _, err := reconciler.Reconcile(context.Background(), cert); err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(cert.Metadata.Finalizers, Finalizer) {
			t.Fatalf("Delete policy finalizer not added: %#v", cert.Metadata.Finalizers)
		}
		if !reflect.DeepEqual(retained.Metadata.OwnerReferences, []OwnerReference{certhubOwnerReference(cert)}) || retained.Metadata.UID != "stable-uid" || string(retained.Data["tls.crt"]) != "CERT" {
			t.Fatalf("Delete policy Secret did not gain owner reference in place: %#v", retained)
		}
		if !reflect.DeepEqual(kube.operations, []string{"finalizer:add", "owner:set"}) {
			t.Fatalf("owner reference attached before finalizer: %#v", kube.operations)
		}
	})

	t.Run("Delete to Retain preserves cleanup finalizer and removes owner reference", func(t *testing.T) {
		kube := newFakeKube()
		cert := testCertificate()
		cert.Metadata.Finalizers = []string{Finalizer}
		secret := ownedSecret(cert, "old")
		secret.Metadata.OwnerReferences = []OwnerReference{certhubOwnerReference(cert)}
		secret.Metadata.UID = "stable-uid"
		kube.secrets["ns/gateway-tls"] = secret
		reconciler := testReconciler(kube, &fakeBackend{materials: []materialResponse{{meta: certhubclient.ResponseMeta{StatusCode: http.StatusNoContent}}}})

		if _, err := reconciler.Reconcile(context.Background(), cert); err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(cert.Metadata.Finalizers, Finalizer) {
			t.Fatalf("Retain policy cleanup finalizer missing: %#v", cert.Metadata.Finalizers)
		}
		if len(secret.Metadata.OwnerReferences) != 0 {
			t.Fatalf("live Retain Secret kept owner reference that foreground deletion would garbage-collect: %#v", secret.Metadata.OwnerReferences)
		}
		if kube.deleteCount != 0 || kube.writeCount != 0 || secret.Metadata.UID != "stable-uid" || string(secret.Data["tls.crt"]) != "CERT" {
			t.Fatalf("owner-reference removal changed Secret identity or data: %#v", secret)
		}
		if !reflect.DeepEqual(kube.operations, []string{"owner:clear"}) {
			t.Fatalf("unexpected Kubernetes operations: %#v", kube.operations)
		}
	})
}

func TestWriteTimeOwnershipCheckRejectsSwappedSecret(t *testing.T) {
	cert := testCertificate()
	desired := ownedSecret(cert, "new")
	swapped := ownedSecret(cert, "old")
	swapped.Metadata.Annotations[AnnotationOwnerUID] = "other"
	if err := checkWritableExistingSecret(swapped, desired); err == nil {
		t.Fatalf("write-time check accepted swapped unowned Secret")
	}
}

func TestStatusUpdateFailureRequeues(t *testing.T) {
	kube := newFakeKube()
	kube.statusErr = stderrors.New("status denied")
	backend := &fakeBackend{materials: []materialResponse{{value: testMaterial("etag-1"), meta: certhubclient.ResponseMeta{StatusCode: http.StatusOK}}}}
	reconciler := testReconciler(kube, backend)
	cert := testCertificate()

	result, err := reconciler.Reconcile(context.Background(), cert)
	if err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}
	if result.RequeueAfter != reconciler.Backoff {
		t.Fatalf("status failure should requeue with backoff, got %s", result.RequeueAfter)
	}
}

func TestStableReconcileSkipsStatusWritesAndEvents(t *testing.T) {
	t.Run("ready current", func(t *testing.T) {
		kube := newFakeKube()
		cert := testCertificate()
		kube.secrets["ns/gateway-tls"] = ownedSecret(cert, "old")
		backend := &fakeBackend{materials: []materialResponse{
			{meta: certhubclient.ResponseMeta{StatusCode: http.StatusNoContent}},
			{meta: certhubclient.ResponseMeta{StatusCode: http.StatusNoContent}},
		}}
		reconciler := testReconciler(kube, backend)

		if _, err := reconciler.Reconcile(context.Background(), cert); err != nil {
			t.Fatal(err)
		}
		firstConditions := append([]Condition(nil), cert.Status.Conditions...)
		reconciler.Now = func() time.Time { return time.Date(2026, 6, 26, 13, 0, 0, 0, time.UTC) }
		if _, err := reconciler.Reconcile(context.Background(), cert); err != nil {
			t.Fatal(err)
		}
		if kube.statusUpdates != 1 {
			t.Fatalf("status updates = %d; want one transition write", kube.statusUpdates)
		}
		if len(kube.events) != 1 || kube.events[0].Reason != "CertificateReady" {
			t.Fatalf("events repeated for stable Ready status: %#v", kube.events)
		}
		if !reflect.DeepEqual(cert.Status.Conditions, firstConditions) {
			t.Fatalf("stable Ready conditions changed: before=%#v after=%#v", firstConditions, cert.Status.Conditions)
		}
	})

	t.Run("authorization failed", func(t *testing.T) {
		kube := newFakeKube()
		cert := testCertificate()
		backend := &fakeBackend{materials: []materialResponse{
			{err: apiError(http.StatusForbidden, certerrors.CodeDomainNotAuthorized, false, nil)},
			{err: apiError(http.StatusForbidden, certerrors.CodeDomainNotAuthorized, false, nil)},
		}}
		reconciler := testReconciler(kube, backend)

		if _, err := reconciler.Reconcile(context.Background(), cert); err != nil {
			t.Fatal(err)
		}
		firstConditions := append([]Condition(nil), cert.Status.Conditions...)
		reconciler.Now = func() time.Time { return time.Date(2026, 6, 26, 13, 0, 0, 0, time.UTC) }
		if _, err := reconciler.Reconcile(context.Background(), cert); err != nil {
			t.Fatal(err)
		}
		if kube.statusUpdates != 1 || len(kube.events) != 1 {
			t.Fatalf("stable authorization failure wrote status/events: updates=%d events=%#v", kube.statusUpdates, kube.events)
		}
		if !reflect.DeepEqual(cert.Status.Conditions, firstConditions) {
			t.Fatalf("stable authorization conditions changed: before=%#v after=%#v", firstConditions, cert.Status.Conditions)
		}
	})

	t.Run("ownership conflict", func(t *testing.T) {
		kube := newFakeKube()
		cert := testCertificate()
		unowned := ownedSecret(cert, "old")
		unowned.Metadata.Annotations[AnnotationOwnerUID] = "other-owner"
		kube.secrets["ns/gateway-tls"] = unowned
		reconciler := testReconciler(kube, &fakeBackend{})

		if _, err := reconciler.Reconcile(context.Background(), cert); err != nil {
			t.Fatal(err)
		}
		firstConditions := append([]Condition(nil), cert.Status.Conditions...)
		reconciler.Now = func() time.Time { return time.Date(2026, 6, 26, 13, 0, 0, 0, time.UTC) }
		if _, err := reconciler.Reconcile(context.Background(), cert); err != nil {
			t.Fatal(err)
		}
		if kube.statusUpdates != 1 || len(kube.events) != 1 {
			t.Fatalf("stable ownership conflict wrote status/events: updates=%d events=%#v", kube.statusUpdates, kube.events)
		}
		if !reflect.DeepEqual(cert.Status.Conditions, firstConditions) {
			t.Fatalf("stable ownership conditions changed: before=%#v after=%#v", firstConditions, cert.Status.Conditions)
		}
	})
}

func TestConditionTransitionTimeChangesOnlyWithConditionStatus(t *testing.T) {
	first := time.Date(2026, 6, 26, 12, 0, 0, 0, time.UTC)
	second := first.Add(time.Hour)
	third := second.Add(time.Hour)
	status := CerthubCertificateStatus{Conditions: []Condition{
		condition(ConditionReady, ConditionFalse, "Pending", "waiting", first),
	}}

	upsertCondition(&status, condition(ConditionReady, ConditionFalse, "StillPending", "still waiting", second))
	if got := status.Conditions[0].LastTransitionTime; !got.Equal(first) {
		t.Fatalf("same-status update moved transition time to %s", got)
	}
	upsertCondition(&status, condition(ConditionReady, ConditionTrue, "Ready", "ready", third))
	if got := status.Conditions[0].LastTransitionTime; !got.Equal(third) {
		t.Fatalf("status transition time = %s; want %s", got, third)
	}
}

func TestReadyClearsLatchedFailureConditions(t *testing.T) {
	failures := []struct {
		name          string
		status        int
		code          string
		conditionType string
		reason        string
		message       string
	}{
		{"domain not authorized", http.StatusForbidden, certerrors.CodeDomainNotAuthorized, ConditionAuthorizationFailed, "Authorized", "Certhub Application is authorized for this certificate"},
		{"issuer not authorized", http.StatusForbidden, certerrors.CodeIssuerNotAuthorized, ConditionAuthorizationFailed, "Authorized", "Certhub Application is authorized for this certificate"},
		{"source IP denied", http.StatusForbidden, certerrors.CodeApplicationSourceIPDenied, ConditionAuthorizationFailed, "Authorized", "Certhub Application is authorized for this certificate"},
		{"application token required", http.StatusForbidden, certerrors.CodeApplicationTokenRequired, ConditionAuthorizationFailed, "Authorized", "Certhub Application is authorized for this certificate"},
		{"invalid token", http.StatusUnauthorized, certerrors.CodeInvalidToken, ConditionAuthorizationFailed, "Authorized", "Certhub Application is authorized for this certificate"},
		{"issuance failed", http.StatusConflict, certerrors.CodeCertificateIssuanceFailed, ConditionIssuanceFailed, "Issued", "Certificate material is issued"},
		{"certificate revoked", http.StatusConflict, certerrors.CodeCertificateRevoked, ConditionCertificateRevoked, "ActiveVersionAvailable", "Certificate has an active version"},
		{"no active version", http.StatusConflict, certerrors.CodeCertificateNoActiveVersion, ConditionCertificateRevoked, "ActiveVersionAvailable", "Certificate has an active version"},
	}
	recoveries := []struct {
		name     string
		secret   bool
		response materialResponse
		result   string
	}{
		{"synced material", false, materialResponse{value: testMaterial("etag-1"), meta: certhubclient.ResponseMeta{StatusCode: http.StatusOK}}, "synced"},
		{"current material", true, materialResponse{meta: certhubclient.ResponseMeta{StatusCode: http.StatusNoContent}}, "current"},
	}
	failedAt := time.Date(2026, 6, 26, 12, 0, 0, 0, time.UTC)
	recoveredAt := failedAt.Add(time.Hour)
	stableAt := recoveredAt.Add(time.Hour)
	for _, failure := range failures {
		for _, recovery := range recoveries {
			t.Run(failure.name+"/"+recovery.name, func(t *testing.T) {
				kube := newFakeKube()
				cert := testCertificate()
				if recovery.secret {
					kube.secrets["ns/gateway-tls"] = ownedSecret(cert, "etag-1")
				}
				backend := &fakeBackend{materials: []materialResponse{
					{err: apiError(failure.status, failure.code, false, nil)},
					recovery.response,
					{meta: certhubclient.ResponseMeta{StatusCode: http.StatusNoContent}},
					{meta: certhubclient.ResponseMeta{StatusCode: http.StatusNoContent}},
				}}
				reconciler := testReconciler(kube, backend)
				reconciler.Now = func() time.Time { return failedAt }

				if _, err := reconciler.Reconcile(context.Background(), cert); err != nil {
					t.Fatal(err)
				}
				if cert.Status.Phase != PhaseFailed || !hasCondition(cert.Status, failure.conditionType, ConditionTrue) {
					t.Fatalf("failure was not recorded: %#v", cert.Status)
				}

				reconciler.Now = func() time.Time { return recoveredAt }
				result, err := reconciler.Reconcile(context.Background(), cert)
				if err != nil {
					t.Fatal(err)
				}
				if result.Result != recovery.result || cert.Status.Phase != PhaseReady || !hasCondition(cert.Status, ConditionReady, ConditionTrue) {
					t.Fatalf("Certificate did not become Ready: result=%#v status=%#v", result, cert.Status)
				}
				got, ok := findCondition(cert.Status, failure.conditionType)
				if !ok {
					t.Fatalf("%s condition was removed: %#v", failure.conditionType, cert.Status.Conditions)
				}
				want := Condition{Type: failure.conditionType, Status: ConditionFalse, Reason: failure.reason, Message: failure.message, LastTransitionTime: recoveredAt}
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("%s after Ready = %#v; want %#v", failure.conditionType, got, want)
				}
				wantTypes := []string{failure.conditionType, ConditionReady, ConditionAccepted, ConditionSecretSynced}
				if types := conditionTypes(cert.Status); !reflect.DeepEqual(types, wantTypes) {
					t.Fatalf("condition types after Ready = %v; want %v", types, wantTypes)
				}
				metric := `certhub_operator_condition{namespace="ns",name="gateway",condition="` + failure.conditionType + `"} 0`
				if lines := metricLines(reconciler.Metrics); !slices.Contains(lines, metric) {
					t.Fatalf("missing %s in %#v", metric, lines)
				}

				// The first 204 after a 200 changes only status.message; the
				// second one is a fully stable Ready reconcile.
				reconciler.Now = func() time.Time { return stableAt }
				if _, err := reconciler.Reconcile(context.Background(), cert); err != nil {
					t.Fatal(err)
				}
				updates := kube.statusUpdates
				if _, err := reconciler.Reconcile(context.Background(), cert); err != nil {
					t.Fatal(err)
				}
				if kube.statusUpdates != updates {
					t.Fatalf("stable Ready reconcile wrote status: updates=%d want %d", kube.statusUpdates, updates)
				}
				if got, _ := findCondition(cert.Status, failure.conditionType); !reflect.DeepEqual(got, want) {
					t.Fatalf("stable Ready changed %s to %#v; want %#v", failure.conditionType, got, want)
				}
			})
		}
	}
}

func TestReadyWithoutPriorFailureKeepsConditionList(t *testing.T) {
	ready := []Condition{
		{Type: ConditionAccepted, Status: ConditionTrue, Reason: "Accepted", Message: "spec accepted"},
		{Type: ConditionReady, Status: ConditionTrue, Reason: "Ready", Message: "Certificate material is ready"},
		{Type: ConditionSecretSynced, Status: ConditionTrue, Reason: "SecretSynced", Message: "TLS Secret is synced"},
	}
	cases := []struct {
		name      string
		materials []materialResponse
		ensures   []ensureResponse
	}{
		{name: "first sync", materials: []materialResponse{
			{value: testMaterial("etag-1"), meta: certhubclient.ResponseMeta{StatusCode: http.StatusOK}},
		}},
		{name: "after issuing and transient failure", materials: []materialResponse{
			{err: apiError(http.StatusNotFound, certerrors.CodeCertificateNotFound, false, nil)},
			{err: apiError(http.StatusConflict, certerrors.CodeCertificateNotReady, true, nil)},
			{err: stderrors.New("dial tcp 127.0.0.1:443: connect: connection refused")},
			{value: testMaterial("etag-1"), meta: certhubclient.ResponseMeta{StatusCode: http.StatusOK}},
		}, ensures: []ensureResponse{{value: &certhubclient.CertificateResponse{}}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kube := newFakeKube()
			cert := testCertificate()
			backend := &fakeBackend{materials: append(tc.materials, materialResponse{meta: certhubclient.ResponseMeta{StatusCode: http.StatusNoContent}}), ensures: tc.ensures}
			reconciler := testReconciler(kube, backend)
			for len(backend.materials) > 0 {
				if _, err := reconciler.Reconcile(context.Background(), cert); err != nil {
					t.Fatal(err)
				}
			}
			if cert.Status.Phase != PhaseReady {
				t.Fatalf("Certificate did not become Ready: %#v", cert.Status)
			}
			got := make([]Condition, 0, len(cert.Status.Conditions))
			for _, item := range cert.Status.Conditions {
				item.LastTransitionTime = time.Time{}
				got = append(got, item)
			}
			if !reflect.DeepEqual(got, ready) {
				t.Fatalf("never-failed conditions = %#v; want %#v", got, ready)
			}
			for _, line := range metricLines(reconciler.Metrics) {
				for _, failure := range []string{ConditionAuthorizationFailed, ConditionIssuanceFailed, ConditionCertificateRevoked} {
					if strings.HasPrefix(line, "certhub_operator_condition{") && strings.Contains(line, `condition="`+failure+`"`) {
						t.Fatalf("never-failed Certificate exports %s metric: %q", failure, line)
					}
				}
			}
		})
	}
}

func TestRetryIDKeepsTerminalIssuanceFailureUntilMaterialIsReady(t *testing.T) {
	kube := newFakeKube()
	cert := testCertificate()
	backend := &fakeBackend{materials: []materialResponse{
		{err: apiError(http.StatusConflict, certerrors.CodeCertificateIssuanceFailed, false, nil)},
		{err: apiError(http.StatusConflict, certerrors.CodeCertificateIssuanceFailed, false, nil)},
		{value: testMaterial("etag-1"), meta: certhubclient.ResponseMeta{StatusCode: http.StatusOK}},
	}}
	reconciler := testReconciler(kube, backend)

	if _, err := reconciler.Reconcile(context.Background(), cert); err != nil {
		t.Fatal(err)
	}
	cert.Metadata.Annotations[AnnotationRetryID] = "retry-1"
	if _, err := reconciler.Reconcile(context.Background(), cert); err != nil {
		t.Fatal(err)
	}
	if cert.Status.Phase != PhaseFailed || !hasCondition(cert.Status, ConditionIssuanceFailed, ConditionTrue) {
		t.Fatalf("retry ID cleared terminal issuance failure: %#v", cert.Status)
	}
	if cert.Status.ObservedRetryID != retryIDMarker("retry-1") {
		t.Fatalf("retry ID was not observed: %q", cert.Status.ObservedRetryID)
	}
	if _, err := reconciler.Reconcile(context.Background(), cert); err != nil {
		t.Fatal(err)
	}
	if cert.Status.Phase != PhaseReady || !hasCondition(cert.Status, ConditionIssuanceFailed, ConditionFalse) {
		t.Fatalf("repaired issuance failure was not cleared: %#v", cert.Status)
	}
}

func TestRetryIDStoredAsHashMarker(t *testing.T) {
	kube := newFakeKube()
	backend := &fakeBackend{materials: []materialResponse{{meta: certhubclient.ResponseMeta{StatusCode: http.StatusNoContent}}}}
	reconciler := testReconciler(kube, backend)
	cert := testCertificate()
	cert.Metadata.Annotations[AnnotationRetryID] = "cth_app_v1_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"
	kube.secrets["ns/gateway-tls"] = ownedSecret(cert, "old")

	if _, err := reconciler.Reconcile(context.Background(), cert); err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}
	if cert.Status.ObservedRetryID == "" || strings.Contains(cert.Status.ObservedRetryID, "cth_app_v1_") {
		t.Fatalf("retry id was not safely marked: %q", cert.Status.ObservedRetryID)
	}
}

func TestRetainPolicyClearsLegacyOwnerBeforeCRDeletion(t *testing.T) {
	kube := newFakeKube()
	cert := testCertificate()
	now := time.Now().UTC()
	cert.Metadata.DeletionTimestamp = &now
	cert.Metadata.Finalizers = []string{Finalizer}
	secret := ownedSecret(cert, "old")
	secret.Metadata.OwnerReferences = []OwnerReference{certhubOwnerReference(cert)}
	kube.secrets["ns/gateway-tls"] = secret
	reconciler := testReconciler(kube, &fakeBackend{})

	if _, err := reconciler.Reconcile(context.Background(), cert); err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}
	if kube.deleteCount != 0 || kube.secrets["ns/gateway-tls"] == nil {
		t.Fatalf("Retain policy removed the target Secret")
	}
	if kube.clearOwnerReferencesCount != 1 || len(secret.Metadata.OwnerReferences) != 0 {
		t.Fatalf("owner reference was not cleared")
	}
	if slices.Contains(cert.Metadata.Finalizers, Finalizer) {
		t.Fatalf("finalizer not removed after Secret retention: %#v", cert.Metadata.Finalizers)
	}
	if !reflect.DeepEqual(kube.operations, []string{"owner:clear", "finalizer:remove"}) {
		t.Fatalf("Retain finalizer released before owner cleanup: %#v", kube.operations)
	}
}

func TestRetainFinalizerRemovalFailureLeavesDetachedSecretAndTerminatingCertificate(t *testing.T) {
	kube := newFakeKube()
	cert := testCertificate()
	now := time.Now().UTC()
	cert.Metadata.DeletionTimestamp = &now
	cert.Metadata.Finalizers = []string{Finalizer}
	secret := ownedSecret(cert, "old")
	secret.Metadata.OwnerReferences = []OwnerReference{certhubOwnerReference(cert)}
	kube.secrets["ns/gateway-tls"] = secret
	kube.finalizerErr = stderrors.New("finalizer patch denied")
	reconciler := testReconciler(kube, &fakeBackend{})

	result, err := reconciler.Reconcile(context.Background(), cert)
	if err == nil || result.Result != "finalizer_failed" {
		t.Fatalf("unexpected finalizer removal failure: result=%#v err=%v", result, err)
	}
	if len(secret.Metadata.OwnerReferences) != 0 || !slices.Contains(cert.Metadata.Finalizers, Finalizer) {
		t.Fatalf("retention cleanup did not safely stop: secret=%#v cert=%#v", secret.Metadata, cert.Metadata)
	}
	if _, ok := kube.secrets["ns/gateway-tls"]; !ok {
		t.Fatal("retained Secret disappeared")
	}

	kube.finalizerErr = nil
	result, err = reconciler.Reconcile(context.Background(), cert)
	if err != nil || result.Result != "deleted" || slices.Contains(cert.Metadata.Finalizers, Finalizer) {
		t.Fatalf("cleanup did not finish after permission restore: result=%#v err=%v finalizers=%#v", result, err, cert.Metadata.Finalizers)
	}
	if kube.clearOwnerReferencesCount != 1 {
		t.Fatalf("detached Secret was patched repeatedly: %d", kube.clearOwnerReferencesCount)
	}
}

func TestDeletePolicyDeletesOnlyOwnedSecret(t *testing.T) {
	kube := newFakeKube()
	cert := testCertificate()
	now := time.Now().UTC()
	cert.Metadata.DeletionTimestamp = &now
	cert.Metadata.Finalizers = []string{Finalizer}
	cert.Spec.SecretDeletionPolicy = PolicyDelete
	kube.secrets["ns/gateway-tls"] = ownedSecret(cert, "old")
	reconciler := testReconciler(kube, &fakeBackend{})

	if _, err := reconciler.Reconcile(context.Background(), cert); err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}
	if kube.deleteCount != 1 {
		t.Fatalf("expected owned secret deletion, got %d", kube.deleteCount)
	}
	if _, ok := kube.secrets["ns/gateway-tls"]; ok {
		t.Fatalf("secret still present")
	}
	if len(cert.Metadata.Finalizers) != 0 {
		t.Fatalf("finalizer not removed: %#v", cert.Metadata.Finalizers)
	}
	if len(reconciler.Backend.(*fakeBackend).calls) != 0 {
		t.Fatalf("delete called backend: %#v", reconciler.Backend.(*fakeBackend).calls)
	}
	if !reflect.DeepEqual(kube.operations, []string{"secret:delete", "finalizer:remove"}) {
		t.Fatalf("finalizer released before preconditioned deletion: %#v", kube.operations)
	}
}

func TestDeleteFailurePreservesFinalizer(t *testing.T) {
	kube := newFakeKube()
	cert := testCertificate()
	now := time.Now().UTC()
	cert.Metadata.DeletionTimestamp = &now
	cert.Metadata.Finalizers = []string{Finalizer}
	cert.Spec.SecretDeletionPolicy = PolicyDelete
	kube.secrets["ns/gateway-tls"] = ownedSecret(cert, "old")
	kube.deleteErr = stderrors.New("delete denied")
	reconciler := testReconciler(kube, &fakeBackend{})

	result, err := reconciler.Reconcile(context.Background(), cert)
	if err != nil || result.Result != "delete_failed" || !slices.Contains(cert.Metadata.Finalizers, Finalizer) {
		t.Fatalf("delete failure released finalizer: result=%#v err=%v finalizers=%#v", result, err, cert.Metadata.Finalizers)
	}
}

func TestDeletePendingPreservesFinalizerUntilSecretIsAbsent(t *testing.T) {
	kube := newFakeKube()
	cert := testCertificate()
	now := time.Now().UTC()
	cert.Metadata.DeletionTimestamp = &now
	cert.Metadata.Finalizers = []string{Finalizer}
	cert.Spec.SecretDeletionPolicy = PolicyDelete
	kube.secrets["ns/gateway-tls"] = ownedSecret(cert, "old")
	kube.deleteErr = ErrDeletionPending
	reconciler := testReconciler(kube, &fakeBackend{})

	result, err := reconciler.Reconcile(context.Background(), cert)
	if err != nil || result.Result != "delete_pending" || result.RequeueAfter != reconciler.Backoff {
		t.Fatalf("pending deletion result=%#v err=%v", result, err)
	}
	if !slices.Contains(cert.Metadata.Finalizers, Finalizer) || kube.secrets["ns/gateway-tls"] == nil {
		t.Fatalf("pending deletion released protection: cert=%#v secret=%#v", cert.Metadata, kube.secrets["ns/gateway-tls"])
	}
	if slices.Contains(kube.operations, "finalizer:remove") {
		t.Fatalf("pending deletion removed finalizer: %#v", kube.operations)
	}

	kube.deleteErr = nil
	result, err = reconciler.Reconcile(context.Background(), cert)
	if err != nil || result.Result != "deleted" || slices.Contains(cert.Metadata.Finalizers, Finalizer) {
		t.Fatalf("completed deletion did not release finalizer: result=%#v err=%v cert=%#v", result, err, cert.Metadata)
	}
}

func TestStatusAlwaysObservesReconciledGeneration(t *testing.T) {
	kube := newFakeKube()
	cert := testCertificate()
	cert.Metadata.Generation = 7
	kube.secrets["ns/gateway-tls"] = ownedSecret(cert, "old")
	reconciler := testReconciler(kube, &fakeBackend{materials: []materialResponse{{meta: certhubclient.ResponseMeta{StatusCode: http.StatusNoContent}}}})

	if _, err := reconciler.Reconcile(context.Background(), cert); err != nil {
		t.Fatal(err)
	}
	if cert.Status.ObservedGeneration != 7 || kube.statusUpdates != 1 {
		t.Fatalf("status generation = %d, writes=%d", cert.Status.ObservedGeneration, kube.statusUpdates)
	}

	cert.Metadata.Generation = 8
	reconciler.Backend = &fakeBackend{materials: []materialResponse{{meta: certhubclient.ResponseMeta{StatusCode: http.StatusNoContent}}}}
	if _, err := reconciler.Reconcile(context.Background(), cert); err != nil {
		t.Fatal(err)
	}
	if cert.Status.ObservedGeneration != 8 || kube.statusUpdates != 2 {
		t.Fatalf("new generation was not persisted: status=%#v writes=%d", cert.Status, kube.statusUpdates)
	}
}

func TestDeletePolicyRechecksOwnershipAtDeleteTime(t *testing.T) {
	kube := newFakeKube()
	cert := testCertificate()
	now := time.Now().UTC()
	cert.Metadata.DeletionTimestamp = &now
	cert.Metadata.Finalizers = []string{Finalizer}
	cert.Spec.SecretDeletionPolicy = PolicyDelete
	owned := ownedSecret(cert, "old")
	swapped := ownedSecret(cert, "old")
	swapped.Metadata.Annotations[AnnotationOwnerUID] = "other"
	kube.secrets["ns/gateway-tls"] = owned
	kube.beforeDelete = func() {
		kube.secrets["ns/gateway-tls"] = swapped
	}
	reconciler := testReconciler(kube, &fakeBackend{})

	result, err := reconciler.Reconcile(context.Background(), cert)
	if err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}
	if result.RequeueAfter != reconciler.Backoff {
		t.Fatalf("expected backoff for delete race, got %s", result.RequeueAfter)
	}
	if kube.deleteCount != 0 {
		t.Fatalf("swapped secret was deleted")
	}
}

func TestDeletePolicyRetainsUnownedSecret(t *testing.T) {
	kube := newFakeKube()
	cert := testCertificate()
	now := time.Now().UTC()
	cert.Metadata.DeletionTimestamp = &now
	cert.Metadata.Finalizers = []string{Finalizer}
	cert.Spec.SecretDeletionPolicy = PolicyDelete
	unowned := ownedSecret(cert, "old")
	unowned.Metadata.Labels[LabelCertificateName] = "other"
	kube.secrets["ns/gateway-tls"] = unowned
	reconciler := testReconciler(kube, &fakeBackend{})

	if _, err := reconciler.Reconcile(context.Background(), cert); err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}
	if kube.deleteCount != 0 {
		t.Fatalf("unowned secret was deleted")
	}
	if _, ok := kube.secrets["ns/gateway-tls"]; !ok {
		t.Fatalf("unowned secret removed")
	}
	if !slices.Contains(cert.Metadata.Finalizers, Finalizer) {
		t.Fatalf("finalizer released without verified cleanup: %#v", cert.Metadata.Finalizers)
	}
}

func TestBackendTransportOutagePreservesSecretThenRecovers(t *testing.T) {
	kube := newFakeKube()
	cert := testCertificate()
	old := ownedSecret(cert, "old-etag")
	old.Data["tls.crt"] = []byte("OLD-CERT")
	kube.secrets["ns/gateway-tls"] = old
	backend := &fakeBackend{
		materials: []materialResponse{
			{err: stderrors.New("dial tcp 127.0.0.1:443: connect: connection refused")},
			{value: testMaterial("new-etag"), meta: certhubclient.ResponseMeta{StatusCode: http.StatusOK}},
		},
	}
	reconciler := testReconciler(kube, backend)

	result, err := reconciler.Reconcile(context.Background(), cert)
	if err != nil {
		t.Fatalf("first reconcile failed: %v", err)
	}
	if result.RequeueAfter != reconciler.Backoff || result.Result != "backend_unavailable" || result.BackendCode != "transport" {
		t.Fatalf("unexpected outage result: %#v", result)
	}
	if string(kube.secrets["ns/gateway-tls"].Data["tls.crt"]) != "OLD-CERT" {
		t.Fatalf("existing secret changed during backend outage")
	}
	if cert.Status.Phase != PhasePending || !hasCondition(cert.Status, ConditionReady, ConditionFalse) {
		t.Fatalf("unexpected transient status: %#v", cert.Status)
	}

	result, err = reconciler.Reconcile(context.Background(), cert)
	if err != nil {
		t.Fatalf("recovery reconcile failed: %v", err)
	}
	if result.RequeueAfter != reconciler.ResyncInterval || result.Result != "synced" {
		t.Fatalf("unexpected recovery result: %#v", result)
	}
	if string(kube.secrets["ns/gateway-tls"].Data["tls.crt"]) != "FULLCHAIN" {
		t.Fatalf("secret was not updated after backend recovery")
	}
	if kube.secrets["ns/gateway-tls"].Metadata.Annotations[AnnotationMaterialETag] != "new-etag" {
		t.Fatalf("new etag not stored: %#v", kube.secrets["ns/gateway-tls"].Metadata.Annotations)
	}
	if cert.Status.Phase != PhaseReady || !hasCondition(cert.Status, ConditionReady, ConditionTrue) {
		t.Fatalf("unexpected recovered status: %#v", cert.Status)
	}
}

func TestRetryAfterFromBackendError(t *testing.T) {
	kube := newFakeKube()
	backend := &fakeBackend{
		materials: []materialResponse{{err: apiError(http.StatusConflict, certerrors.CodeCertificateNotReady, true, ptr(17))}},
	}
	reconciler := testReconciler(kube, backend)
	cert := testCertificate()

	result, err := reconciler.Reconcile(context.Background(), cert)
	if err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}
	if result.RequeueAfter != 17*time.Second {
		t.Fatalf("Retry-After not honored: %s", result.RequeueAfter)
	}
	if cert.Status.Phase != PhaseIssuing || !hasCondition(cert.Status, ConditionSecretSynced, ConditionFalse) {
		t.Fatalf("unexpected status: %#v", cert.Status)
	}
}

func TestRuntimeSchedulesRetryAfterPerCertificate(t *testing.T) {
	kube := newFakeKube()
	kube.certificates = []*CerthubCertificate{testCertificate()}
	backend := &fakeBackend{
		materials: []materialResponse{{err: apiError(http.StatusConflict, certerrors.CodeCertificateNotReady, true, ptr(17))}},
	}
	runtime := &Runtime{
		Config:  Config{WatchNamespaces: []string{"ns"}, ResyncInterval: time.Hour, ReconcileBackoff: 5 * time.Second},
		Kube:    kube,
		Backend: backend,
		Metrics: NewMetrics(),
	}
	sched, clock := testScheduler(t, runtime, testReconciler(kube, backend))
	start := *clock

	if err := sched.resyncAll(context.Background()); err != nil {
		t.Fatalf("resync failed: %v", err)
	}
	sched.reconcileDue(context.Background())

	entry := sched.entries["ns/gateway"]
	if entry == nil || !entry.due.Equal(start.Add(17*time.Second)) {
		t.Fatalf("entry = %#v; want due after the 17s Retry-After", entry)
	}
	if wake := sched.nextWake(); !wake.Equal(start.Add(17 * time.Second)) {
		t.Fatalf("next wake = %s; want the Certificate due time", wake.Sub(start))
	}
	if !reflect.DeepEqual(kube.gotCertificates, []string{"ns/gateway"}) {
		t.Fatalf("Certificate reads = %#v; want one fresh read before reconcile", kube.gotCertificates)
	}
}

func TestRuntimeFailureBackoffIsExponentialPerCertificateAndResets(t *testing.T) {
	kube := newFakeKube()
	kube.certificates = []*CerthubCertificate{testCertificate()}
	transport := materialResponse{err: stderrors.New("dial tcp: connection refused")}
	backend := &fakeBackend{materials: []materialResponse{
		transport, transport, transport,
		{meta: certhubclient.ResponseMeta{StatusCode: http.StatusNoContent}},
		transport,
	}}
	runtime := &Runtime{
		Config:  Config{WatchNamespaces: []string{"ns"}, ResyncInterval: time.Hour, ReconcileBackoff: 5 * time.Second},
		Kube:    kube,
		Backend: backend,
		Metrics: NewMetrics(),
	}
	sched, clock := testScheduler(t, runtime, testReconciler(kube, backend))
	if err := sched.resyncAll(context.Background()); err != nil {
		t.Fatalf("resync failed: %v", err)
	}

	for i, want := range []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, time.Hour, 5 * time.Second} {
		sched.reconcileDue(context.Background())
		entry := sched.entries["ns/gateway"]
		if got := entry.due.Sub(*clock); got != want {
			t.Fatalf("reconcile %d requeue = %s; want %s", i+1, got, want)
		}
		*clock = entry.due
	}
	if len(backend.materials) != 0 {
		t.Fatalf("unused backend responses: %d", len(backend.materials))
	}
}

func TestRuntimeFailureBackoffCap(t *testing.T) {
	runtime := &Runtime{Config: Config{ResyncInterval: 6 * time.Hour, ReconcileBackoff: time.Minute}}
	var got []time.Duration
	for failures := 1; failures <= 8; failures++ {
		got = append(got, runtime.failureBackoff(failures))
	}
	want := []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 16 * time.Minute, 32 * time.Minute, 32 * time.Minute, 32 * time.Minute}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("backoff = %v; want %v", got, want)
	}
	runtime.Config.ResyncInterval = 10 * time.Minute
	if got := runtime.failureBackoff(10); got != 10*time.Minute {
		t.Fatalf("backoff capped by resync = %s; want 10m", got)
	}
	runtime.Config.ResyncInterval = 30 * time.Second
	if got := runtime.failureBackoff(10); got != time.Minute {
		t.Fatalf("backoff with resync below base = %s; want base 1m", got)
	}
}

func TestRuntimeResyncCoversNamespacesDespiteListFailure(t *testing.T) {
	kube := newFakeKube()
	first := testCertificate()
	first.Metadata.Namespace = "first"
	second := testCertificate()
	second.Metadata.Namespace = "third"
	second.Metadata.Name = "second"
	second.Metadata.UID = "uid-2"
	kube.certificatesByNamespace = map[string][]*CerthubCertificate{
		"first": {first},
		"third": {second},
	}
	kube.listErrors = map[string]error{"second": stderrors.New("list denied")}
	backend := &fakeBackend{materials: []materialResponse{
		{value: testMaterial("first-etag"), meta: certhubclient.ResponseMeta{StatusCode: http.StatusOK}},
		{value: testMaterial("third-etag"), meta: certhubclient.ResponseMeta{StatusCode: http.StatusOK}},
	}}
	runtime := &Runtime{
		Config: Config{
			WatchNamespaces:  []string{"first", "second", "third"},
			ResyncInterval:   time.Hour,
			ReconcileBackoff: 5 * time.Second,
		},
		Kube:    kube,
		Backend: backend,
		Metrics: NewMetrics(),
	}
	sched, clock := testScheduler(t, runtime, testReconciler(kube, backend))

	err := sched.resyncAll(context.Background())
	if err == nil || !strings.Contains(err.Error(), "second") {
		t.Fatalf("resync error = %v", err)
	}
	if got := sched.nextResync.Sub(*clock); got != 5*time.Second {
		t.Fatalf("next list = %s; want list failure backoff", got)
	}
	if !reflect.DeepEqual(kube.listedNamespaces, []string{"first", "second", "third"}) {
		t.Fatalf("listed namespaces = %#v", kube.listedNamespaces)
	}
	sched.reconcileDue(context.Background())
	if kube.writeCount != 2 {
		t.Fatalf("writes = %d; want successful namespaces to reconcile", kube.writeCount)
	}
}

func TestRuntimeEmptyNamespaceListUsesClusterScope(t *testing.T) {
	kube := newFakeKube()
	backend := &fakeBackend{}
	runtime := &Runtime{
		Config:  Config{ResyncInterval: time.Hour, ReconcileBackoff: 5 * time.Second},
		Kube:    kube,
		Backend: backend,
		Metrics: NewMetrics(),
	}
	sched, clock := testScheduler(t, runtime, testReconciler(kube, backend))

	if err := sched.resyncAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(kube.listedNamespaces, []string{""}) {
		t.Fatalf("listed namespaces = %#v; want cluster-wide empty namespace", kube.listedNamespaces)
	}
	if got := sched.nextResync.Sub(*clock); got != time.Hour {
		t.Fatalf("next list = %s; want resync interval", got)
	}
}

func TestRuntimeMultiplexesNamespaceWatches(t *testing.T) {
	kube := newFakeKube()
	kube.watchChannels = map[string]chan CertificateWatchEvent{
		"first":  make(chan CertificateWatchEvent, 1),
		"second": make(chan CertificateWatchEvent, 1),
	}
	runtime := &Runtime{
		Config: Config{WatchNamespaces: []string{"first", "second"}},
		Kube:   kube,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	events, err := runtime.watchCertificateChanges(ctx)
	if err != nil {
		t.Fatal(err)
	}
	kube.watchChannels["second"] <- CertificateWatchEvent{Type: "ADDED", Certificate: testCertificate()}
	select {
	case change := <-events:
		if change.namespace != "second" || change.event.Type != "ADDED" {
			t.Fatalf("unexpected watch change: %#v", change)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for namespace watch event")
	}
	if !reflect.DeepEqual(kube.watchedNamespaces, []string{"first", "second"}) {
		t.Fatalf("watched namespaces = %#v", kube.watchedNamespaces)
	}
}

func TestRuntimeFiltersStatusOnlyWatchChanges(t *testing.T) {
	runtime := &Runtime{Config: Config{ResyncInterval: time.Hour, ReconcileBackoff: 5 * time.Second}}
	sched, clock := testScheduler(t, runtime, testReconciler(newFakeKube(), &fakeBackend{}))
	base := testCertificate()
	base.Metadata.ResourceVersion = "1"
	sched.observe("ns", base)
	// dueAfter reports whether the event made the Certificate due now, then
	// moves it back to a later due time for the next check.
	dueAfter := func(eventType string, cert *CerthubCertificate) bool {
		t.Helper()
		sched.handleWatchEvent(namespacedCertificateWatchEvent{namespace: "ns", event: CertificateWatchEvent{Type: eventType, Certificate: cert}})
		entry := sched.entries["ns/gateway"]
		if entry == nil {
			return false
		}
		due := !entry.due.After(*clock)
		sched.schedule(entry, clock.Add(time.Hour))
		return due
	}
	sched.schedule(sched.entries["ns/gateway"], clock.Add(time.Hour))

	statusOnly := cloneTestCertificate(base)
	statusOnly.Metadata.ResourceVersion = "2"
	statusOnly.Status.Phase = PhaseReady
	if dueAfter("MODIFIED", statusOnly) {
		t.Fatal("status-only watch change triggered reconciliation")
	}

	generation := cloneTestCertificate(statusOnly)
	generation.Metadata.Generation++
	if !dueAfter("MODIFIED", generation) {
		t.Fatal("generation change was ignored")
	}

	retry := cloneTestCertificate(generation)
	retry.Metadata.Annotations[AnnotationRetryID] = "retry-2"
	if !dueAfter("MODIFIED", retry) {
		t.Fatal("retry annotation change was ignored")
	}

	spec := cloneTestCertificate(retry)
	spec.Spec.Domains = []string{"new.example.com"}
	if !dueAfter("MODIFIED", spec) {
		t.Fatal("spec change was ignored")
	}

	finalizer := cloneTestCertificate(spec)
	finalizer.Metadata.Finalizers = []string{Finalizer}
	if !dueAfter("MODIFIED", finalizer) {
		t.Fatal("finalizer change was ignored")
	}

	deleting := cloneTestCertificate(finalizer)
	now := time.Now().UTC()
	deleting.Metadata.DeletionTimestamp = &now
	if !dueAfter("MODIFIED", deleting) {
		t.Fatal("deletion timestamp change was ignored")
	}
	if dueAfter("DELETED", deleting) {
		t.Fatal("deleted watch event triggered reconciliation")
	}
	if _, ok := sched.entries["ns/gateway"]; ok {
		t.Fatal("deleted Certificate stayed in the queue")
	}
	if !dueAfter("ADDED", base) {
		t.Fatal("re-created certificate was ignored after deletion")
	}
	if len(sched.entries) != 1 || sched.queued() != 1 {
		t.Fatalf("queue size = %d/%d; want one entry", len(sched.entries), sched.queued())
	}
}

func TestRuntimeDeletedCertificatesLeaveQueueAndMetrics(t *testing.T) {
	hasGatewayMetric := func(metrics *Metrics) bool {
		for _, line := range metricLines(metrics) {
			if strings.Contains(line, "certhub_operator_condition") && strings.Contains(line, `name="gateway"`) {
				return true
			}
		}
		return false
	}
	newScheduler := func(t *testing.T) (*scheduler, *fakeKube, *Metrics) {
		t.Helper()
		kube := newFakeKube()
		cert := testCertificate()
		kube.certificates = []*CerthubCertificate{cert}
		reconciler := testReconciler(kube, &fakeBackend{})
		runtime := &Runtime{
			Config: Config{WatchNamespaces: []string{"ns"}, ResyncInterval: time.Hour, ReconcileBackoff: 5 * time.Second},
			Kube:   kube,
		}
		sched, clock := testScheduler(t, runtime, reconciler)
		if err := sched.resyncAll(context.Background()); err != nil {
			t.Fatal(err)
		}
		sched.schedule(sched.entries["ns/gateway"], clock.Add(time.Hour))
		cert.Status.Conditions = []Condition{{Type: ConditionReady, Status: ConditionTrue}}
		reconciler.Metrics.SetCertificateConditions(cert)
		if !hasGatewayMetric(reconciler.Metrics) {
			t.Fatal("test setup did not record a condition metric")
		}
		return sched, kube, reconciler.Metrics
	}
	check := func(t *testing.T, sched *scheduler, metrics *Metrics) {
		t.Helper()
		if len(sched.entries) != 0 || sched.queued() != 0 {
			t.Fatalf("queue size = %d/%d; want deleted Certificate removed", len(sched.entries), sched.queued())
		}
		if hasGatewayMetric(metrics) {
			t.Fatalf("deleted Certificate condition metric remained: %#v", metricLines(metrics))
		}
	}

	t.Run("DELETED event", func(t *testing.T) {
		sched, _, metrics := newScheduler(t)
		sched.handleWatchEvent(namespacedCertificateWatchEvent{namespace: "ns", event: CertificateWatchEvent{Type: "DELETED", Certificate: testCertificate()}})
		check(t, sched, metrics)
	})
	t.Run("periodic list", func(t *testing.T) {
		sched, kube, metrics := newScheduler(t)
		kube.certificates = nil
		if err := sched.resyncAll(context.Background()); err != nil {
			t.Fatal(err)
		}
		check(t, sched, metrics)
	})
	t.Run("relist after expired watch", func(t *testing.T) {
		sched, kube, metrics := newScheduler(t)
		kube.certificates = nil
		sched.handleWatchEvent(namespacedCertificateWatchEvent{namespace: "ns", event: CertificateWatchEvent{Type: WatchEventRelist}})
		sched.resyncExpired(context.Background())
		check(t, sched, metrics)
	})
	t.Run("the watch event starts the list", func(t *testing.T) {
		sched, kube, metrics := newScheduler(t)
		listed := make(chan struct{}, 2)
		kube.afterListItems = func() { listed <- struct{}{} }
		ctx, cancel := context.WithCancel(context.Background())
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			sched.runLists(ctx)
		}()
		<-listed // the first list, which still has the Certificate
		kube.mu.Lock()
		kube.certificates = nil
		kube.mu.Unlock()
		sched.handleWatchEvent(namespacedCertificateWatchEvent{namespace: "ns", event: CertificateWatchEvent{Type: WatchEventRelist}})
		select {
		case <-listed:
		case <-time.After(5 * time.Second):
			t.Error("the expired watch did not start a list")
		}
		cancel()
		<-stopped
		check(t, sched, metrics)
	})
	t.Run("not found when due", func(t *testing.T) {
		sched, kube, metrics := newScheduler(t)
		kube.certificates = nil
		sched.schedule(sched.entries["ns/gateway"], sched.now())
		sched.reconcileDue(context.Background())
		check(t, sched, metrics)
	})
}

// reconcileDue runs every due reconcile to its end.
func (s *scheduler) reconcileDue(ctx context.Context) {
	for s.dispatch(ctx) {
		s.background.Wait()
	}
}

func (s *scheduler) queued() int {
	waiting := 0
	for _, queue := range s.namespaces {
		waiting += len(queue.waiting)
	}
	return waiting
}

func testScheduler(t *testing.T, runtime *Runtime, reconciler *Reconciler) (*scheduler, *time.Time) {
	t.Helper()
	clock := time.Date(2026, 6, 26, 12, 0, 0, 0, time.UTC)
	sched := runtime.newScheduler(reconciler, testLogger(t))
	sched.now = func() time.Time { return clock }
	return sched, &clock
}

func TestRuntimeContinuesAfterInitialNamespaceListFailure(t *testing.T) {
	kube := newFakeKube()
	kube.listErrors = map[string]error{"second": stderrors.New("list denied")}
	backend := &fakeBackend{}
	runtime := &Runtime{
		Config: Config{
			WatchNamespaces:  []string{"first", "second"},
			MetricsBindAddr:  "127.0.0.1:0",
			ResyncInterval:   time.Hour,
			ReconcileBackoff: 5 * time.Second,
		},
		Kube:    kube,
		Backend: backend,
		Metrics: NewMetrics(),
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(20*time.Millisecond, cancel)

	if err := runtime.Run(ctx, io.Discard); err != nil {
		t.Fatalf("runtime stopped on partial initial list failure: %v", err)
	}
	if !reflect.DeepEqual(kube.watchedNamespaces, []string{"first", "second"}) {
		t.Fatalf("watched namespaces = %#v", kube.watchedNamespaces)
	}
}

// A short requeue of one Certificate must not sweep every other Certificate.
// Before per-object scheduling, the shortest requeue in the namespace drove a
// full reconcile of all Certificates, so a Ready Certificate with a 1h requeue
// called the backend on every poll of its pending neighbour.
func TestRuntimeShortRequeueReconcilesOnlyThatCertificate(t *testing.T) {
	t.Run("pending Retry-After", func(t *testing.T) {
		pending := runtimeTestCertificate("ns", "pending", "uid-pending", "pending.example.com")
		ready := runtimeTestCertificate("ns", "ready", "uid-ready", "ready.example.com")
		kube := newFakeKube()
		kube.certificatesByNamespace = map[string][]*CerthubCertificate{"ns": {pending, ready}}
		backend := newDomainBackend(func(domain string) materialResponse {
			if domain == "pending.example.com" {
				return materialResponse{err: apiError(http.StatusConflict, certerrors.CodeCertificateNotReady, true, ptr(1))}
			}
			return materialResponse{meta: certhubclient.ResponseMeta{StatusCode: http.StatusNoContent}}
		})
		runtime := runtimeUnderTest(kube, backend, []string{"ns"}, time.Second)

		runRuntimeFor(t, runtime, 2300*time.Millisecond)

		if got := backend.count("pending.example.com"); got < 2 {
			t.Fatalf("pending Certificate backend calls = %d; want its 1s Retry-After to be polled", got)
		}
		if got := backend.count("ready.example.com"); got != 1 {
			t.Fatalf("ready Certificate backend calls = %d; want 1 (no sweep caused by another Certificate's requeue)", got)
		}
	})
	t.Run("secret write failure", func(t *testing.T) {
		failing := runtimeTestCertificate("ns", "failing", "uid-failing", "failing.example.com")
		ready := runtimeTestCertificate("ns", "ready", "uid-ready", "ready.example.com")
		kube := newFakeKube()
		kube.writeErr = stderrors.New("admission webhook denied the request")
		kube.certificatesByNamespace = map[string][]*CerthubCertificate{"ns": {failing, ready}}
		backend := newDomainBackend(func(domain string) materialResponse {
			if domain == "failing.example.com" {
				return materialResponse{value: testMaterial("etag"), meta: certhubclient.ResponseMeta{StatusCode: http.StatusOK}}
			}
			return materialResponse{meta: certhubclient.ResponseMeta{StatusCode: http.StatusNoContent}}
		})
		runtime := runtimeUnderTest(kube, backend, []string{"ns"}, 20*time.Millisecond)

		runRuntimeFor(t, runtime, 400*time.Millisecond)

		// Exponential backoff from 20ms retries at about 0, 20, 60, 140 and
		// 300ms. A fixed 20ms requeue would fetch the private key ~20 times.
		if got := backend.count("failing.example.com"); got < 3 || got > 6 {
			t.Fatalf("failing Certificate material fetches = %d; want 3..6 with exponential backoff", got)
		}
		if got := backend.count("ready.example.com"); got != 1 {
			t.Fatalf("ready Certificate backend calls = %d; want 1 (no sweep caused by another Certificate's failure)", got)
		}
	})
}

// A watch event in one namespace must not move the due time of a pending
// requeue in another namespace.
func TestRuntimeWatchEventDoesNotDelayOtherNamespaceRequeue(t *testing.T) {
	failing := runtimeTestCertificate("a", "failing", "uid-failing", "failing.example.com")
	ready := runtimeTestCertificate("b", "ready", "uid-ready", "ready.example.com")
	kube := newFakeKube()
	kube.certificatesByNamespace = map[string][]*CerthubCertificate{"a": {failing}, "b": {ready}}
	kube.watchChannels = map[string]chan CertificateWatchEvent{
		"a": make(chan CertificateWatchEvent, 1),
		"b": make(chan CertificateWatchEvent, 1),
	}
	backend := newDomainBackend(func(domain string) materialResponse {
		if domain == "failing.example.com" {
			return materialResponse{err: stderrors.New("dial tcp: connection refused")}
		}
		return materialResponse{meta: certhubclient.ResponseMeta{StatusCode: http.StatusNoContent}}
	})
	runtime := runtimeUnderTest(kube, backend, []string{"a", "b"}, 200*time.Millisecond)
	changed := cloneTestCertificate(ready)
	changed.Metadata.Generation = 2
	time.AfterFunc(20*time.Millisecond, func() {
		kube.watchChannels["b"] <- CertificateWatchEvent{Type: "MODIFIED", Certificate: changed}
	})

	runRuntimeFor(t, runtime, 600*time.Millisecond)

	if got := backend.count("ready.example.com"); got != 2 {
		t.Fatalf("namespace b backend calls = %d; want initial reconcile plus one for the watch event", got)
	}
	if got := backend.count("failing.example.com"); got < 2 {
		t.Fatalf("namespace a backend calls = %d; want the 200ms requeue to run despite the namespace b watch event", got)
	}
}

func runtimeUnderTest(kube *fakeKube, backend BackendClient, namespaces []string, backoff time.Duration) *Runtime {
	return &Runtime{
		Config: Config{
			WatchNamespaces:  namespaces,
			MetricsBindAddr:  "127.0.0.1:0",
			ResyncInterval:   time.Hour,
			ReconcileBackoff: backoff,
		},
		Kube:    kube,
		Backend: backend,
		Logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		Metrics: NewMetrics(),
	}
}

func runRuntimeFor(t *testing.T, runtime *Runtime, duration time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), duration)
	defer cancel()
	if err := runtime.Run(ctx, io.Discard); err != nil {
		t.Fatalf("runtime failed: %v", err)
	}
}

func runtimeTestCertificate(namespace, name, uid, domain string) *CerthubCertificate {
	cert := testCertificate()
	cert.Metadata.Namespace = namespace
	cert.Metadata.Name = name
	cert.Metadata.UID = uid
	cert.Metadata.Generation = 1
	cert.Spec.Domains = []string{domain}
	cert.Spec.SecretName = name + "-tls"
	return cert
}

// domainBackend answers TLS material requests per requested domain and counts
// the calls for each domain.
type domainBackend struct {
	mu      sync.Mutex
	calls   map[string]int
	respond func(domain string) materialResponse
}

func newDomainBackend(respond func(domain string) materialResponse) *domainBackend {
	return &domainBackend{calls: map[string]int{}, respond: respond}
}

func (b *domainBackend) GetTLSMaterial(_ context.Context, criteria certhubclient.CertificateCriteria, _ certhubclient.RequestOptions) (*material.TLSMaterial, certhubclient.ResponseMeta, error) {
	domain := strings.Join(criteria.Domains, ",")
	b.mu.Lock()
	b.calls[domain]++
	b.mu.Unlock()
	response := b.respond(domain)
	return response.value, response.meta, response.err
}

func (b *domainBackend) EnsureCertificate(context.Context, certhubclient.CertificateCriteria, certhubclient.RequestOptions) (*certhubclient.CertificateResponse, certhubclient.ResponseMeta, error) {
	return nil, certhubclient.ResponseMeta{}, stderrors.New("unexpected ensure call")
}

func (b *domainBackend) count(domain string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.calls[domain]
}

func TestMetricsConditionIsPerResource(t *testing.T) {
	metrics := NewMetrics()
	metrics.PerCertificate = true
	a := testCertificate()
	a.Status.Conditions = []Condition{{Type: ConditionReady, Status: ConditionTrue}}
	b := testCertificate()
	b.Metadata.Name = "other"
	b.Status.Conditions = []Condition{{Type: ConditionReady, Status: ConditionFalse}}
	metrics.SetCertificateConditions(a)
	metrics.SetCertificateConditions(b)

	lines := metricLines(metrics)
	if !slices.Contains(lines, `certhub_operator_condition{namespace="ns",name="gateway",condition="Ready"} 1`) {
		t.Fatalf("missing gateway condition metric: %#v", lines)
	}
	if !slices.Contains(lines, `certhub_operator_condition{namespace="ns",name="other",condition="Ready"} 0`) {
		t.Fatalf("missing other condition metric: %#v", lines)
	}
}

func TestDeletedCertificateClearsConditionMetrics(t *testing.T) {
	metrics := NewMetrics()
	metrics.PerCertificate = true
	cert := testCertificate()
	cert.Status.Conditions = []Condition{{Type: ConditionReady, Status: ConditionTrue}}
	metrics.SetCertificateConditions(cert)
	now := time.Now().UTC()
	cert.Metadata.DeletionTimestamp = &now
	reconciler := testReconciler(newFakeKube(), &fakeBackend{})
	reconciler.Metrics = metrics

	if _, err := reconciler.Reconcile(context.Background(), cert); err != nil {
		t.Fatalf("delete reconcile failed: %v", err)
	}
	for _, line := range metricLines(metrics) {
		if strings.Contains(line, `name="gateway"`) && strings.Contains(line, "certhub_operator_condition") {
			t.Fatalf("deleted condition metric remained: %#v", metricLines(metrics))
		}
	}
}

func TestConfigAndBackendConstruction(t *testing.T) {
	_, err := LoadConfig(func(key string) string {
		values := map[string]string{
			"CERTHUB_URL":   "http://certhub.example",
			"CERTHUB_TOKEN": validOperatorToken,
		}
		return values[key]
	})
	if err == nil {
		t.Fatalf("plain HTTP URL accepted")
	}
	for _, tt := range []struct {
		name  string
		token string
	}{
		{name: "missing token"},
		{name: "malformed token", token: "not-an-application-token"},
		{name: "user token", token: "cth_uat_v1_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := LoadConfig(func(key string) string {
				values := map[string]string{
					"CERTHUB_URL":   "https://certhub.example",
					"CERTHUB_TOKEN": tt.token,
				}
				return values[key]
			})
			if err == nil {
				t.Fatal("invalid token configuration accepted")
			}
		})
	}
	cfg, err := LoadConfig(func(key string) string {
		values := map[string]string{
			"CERTHUB_URL":                        "https://certhub.example",
			"CERTHUB_TOKEN":                      "  " + validOperatorToken + "\n",
			"WATCH_NAMESPACES":                   "apps, staging",
			"CERTHUB_HTTP_RETRY_MAX_ATTEMPTS":    "3",
			"CERTHUB_HTTP_RETRY_INITIAL_BACKOFF": "2s",
			"CERTHUB_HTTP_RETRY_MAX_BACKOFF":     "6s",
		}
		return values[key]
	})
	if err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	if cfg.RetryPolicy.MaxAttempts != 3 || cfg.RetryPolicy.InitialBackoff != 2*time.Second || cfg.RetryPolicy.MaxBackoff != 6*time.Second {
		t.Fatalf("retry policy = %#v", cfg.RetryPolicy)
	}
	if !reflect.DeepEqual(cfg.WatchNamespaces, []string{"apps", "staging"}) {
		t.Fatalf("watch namespaces = %#v", cfg.WatchNamespaces)
	}
	if cfg.Token != validOperatorToken {
		t.Fatalf("token was not trimmed")
	}
	if backend, err := NewHTTPBackendFromConfig(cfg); err != nil || backend == nil {
		t.Fatalf("backend construction failed: %v", err)
	}
}

func TestPerCertificateMetricsAreOptIn(t *testing.T) {
	load := func(value string) (Config, error) {
		return LoadConfig(func(key string) string {
			return map[string]string{
				"CERTHUB_URL":                     "https://certhub.example",
				"CERTHUB_TOKEN":                   validOperatorToken,
				"CERTHUB_METRICS_PER_CERTIFICATE": value,
			}[key]
		})
	}
	for value, want := range map[string]bool{"": false, "false": false, "true": true} {
		if cfg, err := load(value); err != nil || cfg.MetricsPerCertificate != want {
			t.Fatalf("%q = %v, %v; want %v", value, cfg.MetricsPerCertificate, err, want)
		}
	}
	if _, err := load("some"); err == nil {
		t.Fatal("invalid value accepted")
	}
}

func TestOperatorResyncIntervalBounds(t *testing.T) {
	base := map[string]string{
		"CERTHUB_URL":   "https://certhub.example",
		"CERTHUB_TOKEN": validOperatorToken,
	}
	load := func(value string) (Config, error) {
		return LoadConfig(func(key string) string {
			if key == "CERTHUB_RESYNC_INTERVAL" {
				return value
			}
			return base[key]
		})
	}

	cfg, err := load("30s")
	if err != nil || cfg.ResyncInterval != 30*time.Second {
		t.Fatalf("30s resync rejected: cfg=%#v err=%v", cfg, err)
	}
	for _, value := range []string{"29.999s", "soon"} {
		if _, err := load(value); err == nil || !strings.Contains(err.Error(), "at least 30s") {
			t.Fatalf("invalid resync %q returned %v", value, err)
		}
	}
	cfg, err = load("")
	if err != nil || cfg.ResyncInterval != 6*time.Hour {
		t.Fatalf("default resync changed: cfg=%#v err=%v", cfg, err)
	}
}

func TestWatchNamespaceAndLegacyConfigValidation(t *testing.T) {
	base := map[string]string{
		"CERTHUB_URL":   "https://certhub.example",
		"CERTHUB_TOKEN": validOperatorToken,
	}
	load := func(overrides map[string]string) (Config, error) {
		return LoadConfig(func(key string) string {
			if value, ok := overrides[key]; ok {
				return value
			}
			return base[key]
		})
	}
	cfg, err := load(map[string]string{"WATCH_NAMESPACES": " apps "})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg.WatchNamespaces, []string{"apps"}) {
		t.Fatalf("single namespace config = %#v", cfg)
	}
	cfg, err = load(map[string]string{"WATCH_NAMESPACES": "apps,staging"})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg.WatchNamespaces, []string{"apps", "staging"}) {
		t.Fatalf("multi-namespace config = %#v", cfg)
	}
	tests := []struct {
		name      string
		overrides map[string]string
	}{
		{name: "empty item", overrides: map[string]string{"WATCH_NAMESPACES": "apps,,staging"}},
		{name: "invalid namespace", overrides: map[string]string{"WATCH_NAMESPACES": "UPPER"}},
		{name: "duplicate namespace", overrides: map[string]string{"WATCH_NAMESPACES": "apps,apps"}},
		{name: "legacy singular", overrides: map[string]string{"WATCH_NAMESPACE": "apps"}},
		{name: "legacy allowlist", overrides: map[string]string{"CERTHUB_ALLOWED_SECRET_NAMES": "gateway-tls"}},
		{name: "legacy token Secret name", overrides: map[string]string{"CERTHUB_TOKEN_SECRET_NAME": "app-token"}},
		{name: "legacy token Secret key", overrides: map[string]string{"CERTHUB_TOKEN_SECRET_KEY": "token"}},
		{name: "legacy token Secret namespace", overrides: map[string]string{"CERTHUB_TOKEN_SECRET_NAMESPACE": "ops"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := load(tt.overrides); err == nil {
				t.Fatal("invalid namespace configuration accepted")
			}
		})
	}
}

func TestOperatorRetryConfigDefaultsAndValidation(t *testing.T) {
	base := map[string]string{
		"CERTHUB_URL":   "https://certhub.example",
		"CERTHUB_TOKEN": validOperatorToken,
	}
	load := func(overrides map[string]string) (Config, error) {
		return LoadConfig(func(key string) string {
			if value, ok := overrides[key]; ok {
				return value
			}
			return base[key]
		})
	}
	cfg, err := load(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RetryPolicy.MaxAttempts != 5 || cfg.RetryPolicy.InitialBackoff != time.Second || cfg.RetryPolicy.MaxBackoff != 8*time.Second {
		t.Fatalf("default retry policy = %#v", cfg.RetryPolicy)
	}
	tests := []struct {
		name      string
		overrides map[string]string
	}{
		{name: "attempts not integer", overrides: map[string]string{"CERTHUB_HTTP_RETRY_MAX_ATTEMPTS": "many"}},
		{name: "zero attempts", overrides: map[string]string{"CERTHUB_HTTP_RETRY_MAX_ATTEMPTS": "0"}},
		{name: "too many attempts", overrides: map[string]string{"CERTHUB_HTTP_RETRY_MAX_ATTEMPTS": "11"}},
		{name: "initial malformed", overrides: map[string]string{"CERTHUB_HTTP_RETRY_INITIAL_BACKOFF": "soon"}},
		{name: "initial nonpositive", overrides: map[string]string{"CERTHUB_HTTP_RETRY_INITIAL_BACKOFF": "0s"}},
		{name: "maximum malformed", overrides: map[string]string{"CERTHUB_HTTP_RETRY_MAX_BACKOFF": "later"}},
		{name: "maximum below initial", overrides: map[string]string{"CERTHUB_HTTP_RETRY_INITIAL_BACKOFF": "5s", "CERTHUB_HTTP_RETRY_MAX_BACKOFF": "4s"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := load(tt.overrides); err == nil {
				t.Fatal("invalid retry configuration accepted")
			}
		})
	}
	cfg, err = load(map[string]string{
		"CERTHUB_HTTP_RETRY_MAX_ATTEMPTS":    "1",
		"CERTHUB_HTTP_RETRY_INITIAL_BACKOFF": "1ns",
		"CERTHUB_HTTP_RETRY_MAX_BACKOFF":     "1ns",
	})
	if err != nil || cfg.RetryPolicy.MaxAttempts != 1 {
		t.Fatalf("single-attempt policy = %#v, err=%v", cfg.RetryPolicy, err)
	}
}

func TestOperatorExampleRetryConfigurationLoads(t *testing.T) {
	data, err := os.ReadFile("../../config/examples/operator.env")
	if err != nil {
		t.Fatal(err)
	}
	values := make(map[string]string)
	for _, line := range strings.Split(string(data), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok {
			values[key] = value
		}
	}
	cfg, err := LoadConfig(func(key string) string { return values[key] })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RetryPolicy.MaxAttempts != 5 || cfg.RetryPolicy.InitialBackoff != time.Second || cfg.RetryPolicy.MaxBackoff != 8*time.Second {
		t.Fatalf("example retry policy = %#v", cfg.RetryPolicy)
	}
}

func testReconciler(kube *fakeKube, backend *fakeBackend) *Reconciler {
	r := NewReconciler(kube, backend)
	r.Metrics.PerCertificate = true
	r.ResyncInterval = time.Hour
	r.Backoff = 5 * time.Second
	now := time.Date(2026, 6, 26, 12, 0, 0, 0, time.UTC)
	r.Now = func() time.Time { return now }
	r.NewRequestID = func(*CerthubCertificate) string { return "operator-test-request" }
	return r
}

func testLogger(t *testing.T) *slog.Logger {
	t.Helper()
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func testCertificate() *CerthubCertificate {
	return &CerthubCertificate{
		Metadata: Metadata{
			Name:        "gateway",
			Namespace:   "ns",
			UID:         "uid-1",
			Annotations: map[string]string{},
		},
		Spec: CerthubCertificateSpec{
			Domains:    []string{"gateway.example.com"},
			SecretName: "gateway-tls",
			KeyType:    "ecdsa-p256",
		},
	}
}

func cloneTestCertificate(cert *CerthubCertificate) *CerthubCertificate {
	clone := *cert
	clone.Metadata = cert.Metadata
	clone.Metadata.Labels = cloneStringMap(cert.Metadata.Labels)
	clone.Metadata.Annotations = cloneStringMap(cert.Metadata.Annotations)
	clone.Metadata.OwnerReferences = append([]OwnerReference(nil), cert.Metadata.OwnerReferences...)
	clone.Metadata.Finalizers = append([]string(nil), cert.Metadata.Finalizers...)
	clone.Spec = cert.Spec
	clone.Spec.Domains = append([]string(nil), cert.Spec.Domains...)
	clone.Status = cloneCertificateStatus(cert.Status)
	return &clone
}

func cloneStringMap(value map[string]string) map[string]string {
	if value == nil {
		return nil
	}
	clone := make(map[string]string, len(value))
	for key, item := range value {
		clone[key] = item
	}
	return clone
}

func testMaterial(etag string) *material.TLSMaterial {
	return &material.TLSMaterial{
		CertificateID:     "cert-1",
		Domains:           []string{"gateway.example.com"},
		KeyType:           "ecdsa-p256",
		Version:           3,
		FullchainPEM:      "FULLCHAIN",
		PrivateKeyPEM:     "PRIVATEKEY",
		NotBefore:         time.Date(2026, 6, 26, 0, 0, 0, 0, time.UTC),
		NotAfter:          time.Date(2026, 9, 24, 0, 0, 0, 0, time.UTC),
		FingerprintSHA256: "abc123",
		MaterialETag:      etag,
	}
}

// ownedSecret returns a Secret as the operator writes it for cert. Only the
// Delete policy carries an owner reference.
func ownedSecret(cert *CerthubCertificate, etag string) *Secret {
	var ownerReferences []OwnerReference
	if SecretDeletionPolicy(cert.Spec) == PolicyDelete {
		ownerReferences = []OwnerReference{certhubOwnerReference(cert)}
	}
	return &Secret{
		Metadata: Metadata{
			Name:      cert.Spec.SecretName,
			Namespace: cert.Metadata.Namespace,
			Labels: map[string]string{
				LabelManagedBy:       ManagedByValue,
				LabelCertificateName: cert.Metadata.Name,
			},
			Annotations: map[string]string{
				AnnotationOwnerUID:     cert.Metadata.UID,
				AnnotationMaterialETag: etag,
			},
			OwnerReferences: ownerReferences,
		},
		Type: SecretTypeTLS,
		Data: map[string][]byte{
			"tls.crt": []byte("CERT"),
			"tls.key": []byte("KEY"),
		},
	}
}

func apiError(status int, code string, retryable bool, retryAfter *int) error {
	return certerrors.NewAPIError(status, "req-1", retryAfter, certerrors.Envelope{
		Code:              code,
		Message:           "backend message cth_app_v1_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ",
		Retryable:         retryable,
		RetryAfterSeconds: retryAfter,
	})
}

func ptr(value int) *int {
	return &value
}

func hasCondition(status CerthubCertificateStatus, conditionType, value string) bool {
	for _, condition := range status.Conditions {
		if condition.Type == conditionType && condition.Status == value {
			return true
		}
	}
	return false
}

func findCondition(status CerthubCertificateStatus, conditionType string) (Condition, bool) {
	for _, condition := range status.Conditions {
		if condition.Type == conditionType {
			return condition, true
		}
	}
	return Condition{}, false
}

func conditionTypes(status CerthubCertificateStatus) []string {
	types := make([]string, 0, len(status.Conditions))
	for _, condition := range status.Conditions {
		types = append(types, condition.Type)
	}
	return types
}

func eventMessages(events []Event) []string {
	out := make([]string, 0, len(events))
	for _, event := range events {
		out = append(out, event.Message)
	}
	return out
}

func metricLines(metrics *Metrics) []string {
	return strings.Split(strings.TrimSpace(string(metrics.render())), "\n")
}

type responseRecorder struct {
	header http.Header
	body   *strings.Builder
	code   int
}

func (r *responseRecorder) Header() http.Header {
	return r.header
}

func (r *responseRecorder) Write(data []byte) (int, error) {
	return r.body.Write(data)
}

func (r *responseRecorder) WriteHeader(statusCode int) {
	r.code = statusCode
}

type materialResponse struct {
	value *material.TLSMaterial
	meta  certhubclient.ResponseMeta
	err   error
}

type ensureResponse struct {
	value *certhubclient.CertificateResponse
	meta  certhubclient.ResponseMeta
	err   error
}

type fakeBackend struct {
	mu          sync.Mutex
	calls       []string
	materials   []materialResponse
	ensures     []ensureResponse
	ifNoneMatch string
	criteria    []certhubclient.CertificateCriteria
}

func (f *fakeBackend) GetTLSMaterial(_ context.Context, criteria certhubclient.CertificateCriteria, opts certhubclient.RequestOptions) (*material.TLSMaterial, certhubclient.ResponseMeta, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "GetTLSMaterial")
	f.criteria = append(f.criteria, criteria)
	f.ifNoneMatch = opts.IfNoneMatch
	if len(f.materials) == 0 {
		return nil, certhubclient.ResponseMeta{}, stderrors.New("unexpected material call")
	}
	next := f.materials[0]
	f.materials = f.materials[1:]
	return next.value, next.meta, next.err
}

func (f *fakeBackend) EnsureCertificate(_ context.Context, criteria certhubclient.CertificateCriteria, _ certhubclient.RequestOptions) (*certhubclient.CertificateResponse, certhubclient.ResponseMeta, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "EnsureCertificate")
	f.criteria = append(f.criteria, criteria)
	if len(f.ensures) == 0 {
		return nil, certhubclient.ResponseMeta{}, stderrors.New("unexpected ensure call")
	}
	next := f.ensures[0]
	f.ensures = f.ensures[1:]
	return next.value, next.meta, next.err
}

type fakeKube struct {
	mu                        sync.Mutex
	secrets                   map[string]*Secret
	certificates              []*CerthubCertificate
	certificatesByNamespace   map[string][]*CerthubCertificate
	listErrors                map[string]error
	listedNamespaces          []string
	gotCertificates           []string
	watchChannels             map[string]chan CertificateWatchEvent
	watchedNamespaces         []string
	statusUpdates             int
	writeCount                int
	clearOwnerReferencesCount int
	deleteCount               int
	events                    []Event
	statusErr                 error
	beforeDelete              func()
	finalizerErr              error
	clearOwnerReferencesErr   error
	writeErr                  error
	deleteErr                 error
	operations                []string
	// secretErrs and certificateErrs fail the next reads.
	secretErrs      []error
	certificateErrs []error
	// afterListItems runs before a list ends.
	afterListItems func()
}

func newFakeKube() *fakeKube {
	return &fakeKube{secrets: map[string]*Secret{}}
}

func (f *fakeKube) GetSecret(_ context.Context, namespace, name string) (*Secret, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.secretErrs) > 0 {
		err := f.secretErrs[0]
		f.secretErrs = f.secretErrs[1:]
		return nil, err
	}
	secret := f.secrets[namespace+"/"+name]
	if secret == nil {
		return nil, ErrNotFound
	}
	return secret, nil
}

func (f *fakeKube) CreateOrUpdateSecret(_ context.Context, secret *Secret) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.writeErr != nil {
		return f.writeErr
	}
	f.writeCount++
	f.operations = append(f.operations, "secret:write")
	f.secrets[secret.Metadata.Namespace+"/"+secret.Metadata.Name] = secret
	return nil
}

func (f *fakeKube) SetSecretOwnerReferences(_ context.Context, secret *Secret, ownerReferences []OwnerReference) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.clearOwnerReferencesErr != nil {
		return f.clearOwnerReferencesErr
	}
	f.clearOwnerReferencesCount++
	if len(ownerReferences) == 0 {
		f.operations = append(f.operations, "owner:clear")
	} else {
		f.operations = append(f.operations, "owner:set")
	}
	secret.Metadata.OwnerReferences = append([]OwnerReference(nil), ownerReferences...)
	return nil
}

func (f *fakeKube) DeleteSecret(_ context.Context, namespace, name string, expected *Secret) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.secrets[namespace+"/"+name]; !ok {
		return ErrNotFound
	}
	if f.beforeDelete != nil {
		f.beforeDelete()
	}
	if f.deleteErr != nil {
		return f.deleteErr
	}
	if err := checkWritableExistingSecret(f.secrets[namespace+"/"+name], expected); err != nil {
		return err
	}
	f.deleteCount++
	f.operations = append(f.operations, "secret:delete")
	delete(f.secrets, namespace+"/"+name)
	return nil
}

func (f *fakeKube) UpdateStatus(ctx context.Context, cert *CerthubCertificate) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	f.statusUpdates++
	if f.statusErr != nil {
		return f.statusErr
	}
	if stored := f.stored(cert.Metadata.Namespace, cert.Metadata.Name); stored != nil {
		stored.Status = cloneCertificateStatus(cert.Status)
	}
	return nil
}

func (f *fakeKube) UpdateFinalizers(_ context.Context, cert *CerthubCertificate, finalizers []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.finalizerErr != nil {
		return f.finalizerErr
	}
	cert.Metadata.Finalizers = append([]string(nil), finalizers...)
	if stored := f.stored(cert.Metadata.Namespace, cert.Metadata.Name); stored != nil {
		stored.Metadata.Finalizers = append([]string(nil), finalizers...)
	}
	if slices.Contains(finalizers, Finalizer) {
		f.operations = append(f.operations, "finalizer:add")
	} else {
		f.operations = append(f.operations, "finalizer:remove")
	}
	return nil
}

func (f *fakeKube) EmitEvent(_ context.Context, event Event) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, event)
	return nil
}

func (f *fakeKube) ListCertificates(_ context.Context, namespace string, handle func(*CerthubCertificate)) error {
	f.mu.Lock()
	f.listedNamespaces = append(f.listedNamespaces, namespace)
	err := f.listErrors[namespace]
	var items []*CerthubCertificate
	for _, cert := range f.items(namespace) {
		items = append(items, cloneTestCertificate(cert))
	}
	f.mu.Unlock()
	for _, cert := range items {
		handle(cert)
	}
	if f.afterListItems != nil {
		f.afterListItems()
	}
	return err
}

func (f *fakeKube) GetCertificate(_ context.Context, namespace, name string) (*CerthubCertificate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gotCertificates = append(f.gotCertificates, namespace+"/"+name)
	if len(f.certificateErrs) > 0 {
		err := f.certificateErrs[0]
		f.certificateErrs = f.certificateErrs[1:]
		return nil, err
	}
	if cert := f.stored(namespace, name); cert != nil {
		return cloneTestCertificate(cert), nil
	}
	return nil, ErrNotFound
}

// items and stored need f.mu.
func (f *fakeKube) items(namespace string) []*CerthubCertificate {
	if f.certificatesByNamespace != nil {
		return f.certificatesByNamespace[namespace]
	}
	return f.certificates
}

func (f *fakeKube) stored(namespace, name string) *CerthubCertificate {
	for _, cert := range f.items(namespace) {
		if cert.Metadata.Namespace == namespace && cert.Metadata.Name == name {
			return cert
		}
	}
	return nil
}

// put stores the Certificate as a user would write it and returns the watch
// event for it.
func (f *fakeKube) put(eventType string, cert *CerthubCertificate) namespacedCertificateWatchEvent {
	f.mu.Lock()
	defer f.mu.Unlock()
	namespace := cert.Metadata.Namespace
	if f.certificatesByNamespace == nil {
		f.certificatesByNamespace = map[string][]*CerthubCertificate{}
	}
	items := slices.DeleteFunc(f.certificatesByNamespace[namespace], func(other *CerthubCertificate) bool { return other.Metadata.Name == cert.Metadata.Name })
	if eventType != "DELETED" {
		items = append(items, cloneTestCertificate(cert))
	}
	f.certificatesByNamespace[namespace] = items
	return namespacedCertificateWatchEvent{namespace: namespace, event: CertificateWatchEvent{Type: eventType, Certificate: cloneTestCertificate(cert)}}
}

func (f *fakeKube) WatchCertificateChanges(ctx context.Context, namespace string) (<-chan CertificateWatchEvent, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.watchedNamespaces = append(f.watchedNamespaces, namespace)
	if ch := f.watchChannels[namespace]; ch != nil {
		return ch, nil
	}
	ch := make(chan CertificateWatchEvent)
	go func() {
		<-ctx.Done()
		close(ch)
	}()
	return ch, nil
}

func (f *fakeKube) DefaultNamespace() string {
	return "ns"
}
