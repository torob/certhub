package workers

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	acmedomain "github.com/torob/certhub/internal/acme"
	appdomain "github.com/torob/certhub/internal/applications"
	"github.com/torob/certhub/internal/certificates"
	dnsdomain "github.com/torob/certhub/internal/dnsproviders"
	"github.com/torob/certhub/internal/storage"
)

func newECDSATestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestACMEIssuanceRefusesWrongChain(t *testing.T) {
	otherCA, _ := newVaultIntermediate(t, "example.com")
	for name, mutate := range map[string]func(*testChain){
		"key of another version":    func(c *testChain) { c.publicKey = newECDSATestKey(t).Public() },
		"another name":              func(c *testChain) { c.leaf.DNSNames = []string{"www.cf.example.com"} },
		"additional name":           func(c *testChain) { c.leaf.DNSNames = append(c.leaf.DNSNames, "www.cf.example.com") },
		"no name":                   func(c *testChain) { c.leaf.DNSNames = nil },
		"expired leaf":              func(c *testChain) { c.leaf.NotAfter = time.Now().Add(-time.Minute) },
		"leaf for a later time":     func(c *testChain) { c.leaf.NotBefore = time.Now().Add(time.Hour) },
		"issuer of another leaf":    func(c *testChain) { c.issuers = [][]byte{otherCA.Raw} },
		"last entry is no DER data": func(c *testChain) { c.issuers = append(c.issuers, []byte("not a certificate")) },
		"leaf only":                 func(c *testChain) { c.issuers = nil },
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newIssuanceWorkerFixture(t)
			configureSuccessfulIssuance(t, &fixture)
			fixture.order.mutateChain = mutate

			job, _, err := fixture.service.CompleteNextIssuanceJob(context.Background(), "worker-1")
			if err == nil || job.Status != certificates.JobStatusPending {
				t.Fatalf("job status = %s, err = %v; want a retry", job.Status, err)
			}
			if len(fixture.store.storeMaterialCalls) != 0 {
				t.Fatal("a wrong chain was stored")
			}
			if call := fixture.store.failJobCalls[0]; call.FailureCode != "acme_certificate_invalid" || !call.Retryable {
				t.Fatalf("failure = %s retryable=%v", call.FailureCode, call.Retryable)
			}
		})
	}
}

// Some CAs do not backdate the leaf, and their clock can be ahead of ours.
func TestACMEIssuanceAcceptsSmallClockSkew(t *testing.T) {
	fixture := newIssuanceWorkerFixture(t)
	configureSuccessfulIssuance(t, &fixture)
	fixture.order.mutateChain = func(c *testChain) { c.leaf.NotBefore = time.Now().Add(30 * time.Second) }
	if _, _, err := fixture.service.CompleteNextIssuanceJob(context.Background(), "worker-1"); err != nil {
		t.Fatal(err)
	}
	if len(fixture.store.storeMaterialCalls) != 1 {
		t.Fatalf("store material calls = %d", len(fixture.store.storeMaterialCalls))
	}
}

// The signature check with such a key takes minutes, so it must not start.
func TestACMEIssuanceRefusesHugeRSAKeyInChain(t *testing.T) {
	modulus := new(big.Int).Lsh(big.NewInt(1), 1<<20)
	modulus.SetBit(modulus, 0, 1)
	otherCA, otherKey := newVaultIntermediate(t, "example.com")
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: otherCA.NotBefore, NotAfter: otherCA.NotAfter, BasicConstraintsValid: true, IsCA: true}
	hugeCA, err := x509.CreateCertificate(rand.Reader, template, otherCA, &rsa.PublicKey{N: modulus, E: 65537}, otherKey)
	if err != nil {
		t.Fatal(err)
	}
	fixture := newIssuanceWorkerFixture(t)
	configureSuccessfulIssuance(t, &fixture)
	fixture.order.mutateChain = func(c *testChain) { c.issuers = [][]byte{hugeCA} }
	_, _, _ = fixture.service.CompleteNextIssuanceJob(context.Background(), "worker-1")
	if call := fixture.store.failJobCalls[0]; call.FailureCode != "acme_certificate_invalid" || !strings.Contains(deref(call.FailureMessage), "RSA key") {
		t.Fatalf("failure = %s: %s", call.FailureCode, deref(call.FailureMessage))
	}
}

// A CA can give one pending order to two versions with the same names. The
// version that is second must not get the certificate of the first one, and it
// must not stay on that order.
func TestACMEIssuanceCreatesNewOrderWhenOrderBelongsToAnotherVersion(t *testing.T) {
	fixture := newIssuanceWorkerFixture(t)
	configureSuccessfulIssuance(t, &fixture)
	shared := fixture.order.order
	shared.Status = "valid"
	fixture.order.waitOrder = shared
	fixture.order.fetchCertificateChain = testChainForKey(t, newECDSATestKey(t), "api.cf.example.com")

	job, _, err := fixture.service.CompleteNextIssuanceJob(context.Background(), "worker-1")
	if err == nil || job.Status != certificates.JobStatusPending || fixture.store.failJobCalls[0].FailureCode != "acme_certificate_invalid" {
		t.Fatalf("first attempt: status=%s err=%v failures=%#v", job.Status, err, fixture.store.failJobCalls)
	}
	if fixture.order.createOrderCalls != 1 || len(fixture.store.storeMaterialCalls) != 0 {
		t.Fatalf("first attempt: created orders=%d stored=%d", fixture.order.createOrderCalls, len(fixture.store.storeMaterialCalls))
	}

	// The CA still has the shared order, and gives a new one on request.
	own := shared
	own.URL, own.FinalizeURL, own.CertificateURL, own.Status = "https://acme.test/order/2", "https://acme.test/order/2/finalize", "https://acme.test/cert/2", "pending"
	fixture.order.storedOrder = shared
	fixture.order.order = own
	fixture.order.waitOrder = acmedomain.Order{}

	job, _, err = fixture.service.CompleteNextIssuanceJob(context.Background(), "worker-1")
	if err != nil || job.Status != certificates.JobStatusSucceeded {
		t.Fatalf("second attempt: status=%s err=%v", job.Status, err)
	}
	if fixture.order.createOrderCalls != 2 {
		t.Fatalf("created orders = %d, want a new order in the second attempt", fixture.order.createOrderCalls)
	}
	stored := fixture.store.storeMaterialCalls[0]
	if deref(stored.ACMEOrderURL) != own.URL {
		t.Fatalf("stored order URL = %q", deref(stored.ACMEOrderURL))
	}
	leafKey, err := keyFingerprint(parseTestPEMCertificates(t, stored.CertPEM)[0].PublicKey)
	if err != nil || leafKey != stored.KeyFingerprintSHA256 {
		t.Fatalf("leaf key = %s, version key = %s, err = %v", leafKey, stored.KeyFingerprintSHA256, err)
	}
}

// A worker can stop between the finalized order and the stored material. The
// retry then uses the certificate that the order already has.
func TestACMEIssuanceResumesOwnValidOrder(t *testing.T) {
	fixture := newIssuanceWorkerFixture(t)
	configureSuccessfulIssuance(t, &fixture)
	signer, privateKeyPEM, err := generatePrivateKey(certificates.KeyTypeECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := fixture.service.KeySet.SealDatabaseValue([]byte(privateKeyPEM), certificatePrivateKeyAAD(fixture.version.ID))
	if err != nil {
		t.Fatal(err)
	}
	fixture.order.order.Status = "valid"
	fixture.order.waitOrder = fixture.order.order
	fixture.order.fetchCertificateChain = testChainForKey(t, signer.(*ecdsa.PrivateKey), "api.cf.example.com")
	fixture.store.version.PrivateKeyPEMEncrypted = &encrypted
	fixture.store.version.ACMEOrderURL = &fixture.order.order.URL

	if _, _, err := fixture.service.CompleteNextIssuanceJob(context.Background(), "worker-1"); err != nil {
		t.Fatal(err)
	}
	if fixture.order.createOrderCalls != 0 || fixture.order.finalizeCalls != 0 || len(fixture.store.storeMaterialCalls) != 1 {
		t.Fatalf("created orders=%d finalized=%d stored=%d", fixture.order.createOrderCalls, fixture.order.finalizeCalls, len(fixture.store.storeMaterialCalls))
	}
}

func testChainForKey(t *testing.T, key *ecdsa.PrivateKey, names ...string) [][]byte {
	t.Helper()
	csr, err := csrForCertificate(key, names)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := testCertificateChainFromCSR(csr, nil)
	if err != nil {
		t.Fatal(err)
	}
	return chain
}

func TestOrderAuthorizationsMustMatchCertificateNames(t *testing.T) {
	authorization := func(identifier string, wildcard bool) acmedomain.Authorization {
		return acmedomain.Authorization{Status: "pending", Identifier: identifier, Wildcard: wildcard, DNSChallenge: &acmedomain.DNSChallenge{URL: "challenge", Token: "token", TXTValue: "txt"}}
	}
	for name, tt := range map[string]struct {
		sans  []string
		authz []acmedomain.Authorization
	}{
		"more authorizations than names": {sans: []string{"api.cf.example.com"}, authz: []acmedomain.Authorization{authorization("api.cf.example.com", false), authorization("api.cf.example.com", false)}},
		"other name":                     {sans: []string{"api.cf.example.com"}, authz: []acmedomain.Authorization{authorization("www.cf.example.com", false)}},
		"other name after a good one":    {sans: []string{"api.cf.example.com", "web.cf.example.com"}, authz: []acmedomain.Authorization{authorization("api.cf.example.com", false), authorization("www.cf.example.com", false)}},
		"name twice":                     {sans: []string{"api.cf.example.com", "web.cf.example.com"}, authz: []acmedomain.Authorization{authorization("api.cf.example.com", false), authorization("api.cf.example.com", false)}},
		"wildcard for an exact name":     {sans: []string{"cf.example.com"}, authz: []acmedomain.Authorization{authorization("cf.example.com", true)}},
		"exact name for a wildcard":      {sans: []string{"*.cf.example.com"}, authz: []acmedomain.Authorization{authorization("cf.example.com", false)}},
		"name that is not a DNS name":    {sans: []string{"cf.example.com"}, authz: []acmedomain.Authorization{authorization("cf example com", false)}},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newIssuanceWorkerFixture(t)
			fixture.order.authz = map[string]acmedomain.Authorization{}
			var order acmedomain.Order
			for i, authz := range tt.authz {
				url := "authz-" + string(rune('a'+i))
				fixture.order.authz[url] = authz
				order.AuthorizationURLs = append(order.AuthorizationURLs, url)
			}

			err := fixture.service.presentAndValidate(context.Background(), acmedomain.OrderClientParams{}, fixture.job, fixture.version, order, tt.sans)
			if code, _ := sanitizedFailure(err); code != "acme_authorization_invalid" || retryableIssuanceFailure(code) {
				t.Fatalf("err = %v, code = %s", err, code)
			}
			if len(fixture.recorder.events) != 0 || len(fixture.store.records) != 0 {
				t.Fatalf("DNS work for a wrong order: events=%v records=%v", fixture.recorder.events, fixture.store.records)
			}
			// The CA must not make the worker walk through a long list.
			if fetched := len(fixture.store.events); fetched > len(tt.sans) || len(tt.authz) > len(tt.sans) && fetched != 0 {
				t.Fatalf("fetched authorizations = %d", fetched)
			}
		})
	}
}

// RFC 8555 identifies a wildcard by the base name and a flag.
func TestOrderAuthorizationsAcceptWildcardFlag(t *testing.T) {
	fixture := newIssuanceWorkerFixture(t)
	challenge := func(id string) *acmedomain.DNSChallenge {
		return &acmedomain.DNSChallenge{URL: "challenge-" + id, Token: "token-" + id, TXTValue: "txt-" + id}
	}
	fixture.order.authz = map[string]acmedomain.Authorization{
		"authz-exact":    {Status: "pending", Identifier: "cf.example.com", DNSChallenge: challenge("exact")},
		"authz-wildcard": {Status: "pending", Identifier: "cf.example.com", Wildcard: true, DNSChallenge: challenge("wildcard")},
	}
	order := acmedomain.Order{AuthorizationURLs: []string{"authz-exact", "authz-wildcard"}}
	if err := fixture.service.presentAndValidate(context.Background(), acmedomain.OrderClientParams{}, fixture.job, fixture.version, order, []string{"*.cf.example.com", "cf.example.com"}); err != nil {
		t.Fatal(err)
	}
	assertEventBefore(t, fixture.recorder.events, "present:cloudflare:_acme-challenge.cf.example.com:txt-exact", "accept:token-exact")
	assertEventBefore(t, fixture.recorder.events, "present:cloudflare:_acme-challenge.cf.example.com:txt-wildcard", "accept:token-wildcard")
}

// deadlineRecorder records the time that is left for each upstream call.
type deadlineRecorder map[string]time.Duration

func (r deadlineRecorder) record(ctx context.Context, call string) {
	r[call] = -1
	if deadline, ok := ctx.Deadline(); ok {
		r[call] = time.Until(deadline)
	}
}

type deadlineOrderManager struct {
	*fakeOrderManager
	calls deadlineRecorder
}

func (m deadlineOrderManager) FetchAuthorization(ctx context.Context, params acmedomain.FetchAuthorizationParams) (acmedomain.Authorization, error) {
	m.calls.record(ctx, "authorization")
	return m.fakeOrderManager.FetchAuthorization(ctx, params)
}

func (m deadlineOrderManager) AcceptChallenge(ctx context.Context, params acmedomain.AcceptChallengeParams) error {
	m.calls.record(ctx, "challenge")
	return m.fakeOrderManager.AcceptChallenge(ctx, params)
}

type deadlineCloudflare struct {
	fakeCloudflareOperator
	calls deadlineRecorder
}

func (o deadlineCloudflare) Present(ctx context.Context, creds dnsdomain.CloudflareCredentials, op dnsdomain.DNS01ChallengeOperation) error {
	o.calls.record(ctx, "present")
	return o.fakeCloudflareOperator.Present(ctx, creds, op)
}

func (o deadlineCloudflare) CleanUp(ctx context.Context, creds dnsdomain.CloudflareCredentials, op dnsdomain.DNS01ChallengeOperation) error {
	o.calls.record(ctx, "cleanup")
	return o.fakeCloudflareOperator.CleanUp(ctx, creds, op)
}

func TestUpstreamCallsHaveTheirOwnDeadline(t *testing.T) {
	fixture := newIssuanceWorkerFixture(t)
	configureSuccessfulIssuance(t, &fixture)
	// The limit of the attempt is far away, so it cannot hide a missing one.
	fixture.service.LeaseDuration = 100 * time.Hour
	fixture.service.OrderTimeout = time.Minute
	fixture.service.PropagationTimeout = 2 * time.Minute
	calls := deadlineRecorder{}
	fixture.service.OrderManager = deadlineOrderManager{fakeOrderManager: fixture.order, calls: calls}
	fixture.service.Cloudflare = deadlineCloudflare{fakeCloudflareOperator: fakeCloudflareOperator{recorder: fixture.recorder}, calls: calls}
	fixture.service.TXTVisible = func(ctx context.Context, name, value string) (bool, error) {
		calls.record(ctx, "lookup")
		return fixture.recorder.txtVisible(ctx, name, value)
	}
	// The failure after the accepted challenge starts the cleanup.
	fixture.order.waitOrderErr = errors.New("order poll failed")
	_, _, _ = fixture.service.CompleteNextIssuanceJob(context.Background(), "worker-1")

	for call, limit := range map[string]time.Duration{
		"authorization": time.Minute,
		"challenge":     time.Minute,
		"present":       dnsOperationTimeout,
		"cleanup":       dnsOperationTimeout,
		"lookup":        2 * time.Minute,
	} {
		if left, ok := calls[call]; !ok || left <= 0 || left > limit {
			t.Errorf("%s: called=%v, time left = %s, want at most %s", call, ok, left, limit)
		}
	}
}

func TestAttemptLimitStopsWorkCleansUpAndRetries(t *testing.T) {
	fixture := newIssuanceWorkerFixture(t)
	configureSuccessfulIssuance(t, &fixture)
	const lease = 300 * time.Millisecond
	fixture.service.LeaseDuration = lease
	fixture.service.OrderTimeout = time.Hour
	fixture.order.waitOrderBlock = true
	calls := deadlineRecorder{}
	fixture.service.Cloudflare = deadlineCloudflare{fakeCloudflareOperator: fakeCloudflareOperator{recorder: fixture.recorder}, calls: calls}

	started := time.Now()
	job, _, err := fixture.service.CompleteNextIssuanceJob(context.Background(), "worker-1")
	if err == nil || job.Status != certificates.JobStatusPending {
		t.Fatalf("job status = %s, err = %v; want a retry", job.Status, err)
	}
	if elapsed := time.Since(started); elapsed < issuanceAttemptLeases*lease {
		t.Fatalf("the attempt stopped after %s", elapsed)
	}
	if call := fixture.store.failJobCalls[0]; call.FailureCode != "issuance_timeout" || !call.Retryable {
		t.Fatalf("failure = %s retryable=%v", call.FailureCode, call.Retryable)
	}
	if status := fixture.store.records[0].Status; status != certificates.DNSChallengeStatusCleaned || calls["cleanup"] <= 0 {
		t.Fatalf("challenge status = %s, time for the cleanup = %s", status, calls["cleanup"])
	}
}

// Work that does not react to its deadline must lose the lease, so that
// another worker can claim the job.
func TestLeaseHeartbeatEndsWithoutStop(t *testing.T) {
	fixture := newIssuanceWorkerFixture(t)
	const lease = 30 * time.Millisecond
	workCtx, heartbeat := fixture.service.startIssuanceLeaseHeartbeat(context.Background(), fixture.job.ID, "worker-1", lease)
	select {
	case <-heartbeat.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the heartbeat extends the lease without end")
	}
	if workCtx.Err() == nil {
		t.Fatal("the work context is still open")
	}
	if err := heartbeat.Stop(); err != nil {
		t.Fatalf("heartbeat error = %v", err)
	}
}

func TestIssuanceChecksCurrentApplicationPermission(t *testing.T) {
	issuing := []certificates.JobReason{
		certificates.JobReasonInitialIssue, certificates.JobReasonRenewal, certificates.JobReasonKeyRotation, certificates.JobReasonReissue,
	}
	for name, tt := range map[string]struct {
		withdraw  func(*fakeIssuanceApplications)
		code      string
		retryable bool
		allowed   []certificates.JobReason
	}{
		"domain scope deleted": {withdraw: func(s *fakeIssuanceApplications) { s.scopes = []string{"*.example.com", "example.com"} }, code: "domain_not_authorized"},
		"issuer not allowed":   {withdraw: func(s *fakeIssuanceApplications) { s.issuerAllowed = false }, code: "issuer_not_authorized"},
		"application disabled": {withdraw: func(s *fakeIssuanceApplications) { s.status = appdomain.StatusDisabled }, code: "application_disabled", allowed: []certificates.JobReason{certificates.JobReasonRenewal}},
		"database error":       {withdraw: func(s *fakeIssuanceApplications) { s.err = errors.New("postgresql error") }, code: "application_check_failed", retryable: true},
	} {
		for _, reason := range issuing {
			for issuerType, configure := range map[string]func(*testing.T, *issuanceWorkerFixture){
				"acme":  configureSuccessfulIssuance,
				"vault": func(t *testing.T, f *issuanceWorkerFixture) { configureVaultIssuance(t, f, "app.example.com") },
			} {
				t.Run(name+"/"+string(reason)+"/"+issuerType, func(t *testing.T) {
					fixture := newIssuanceWorkerFixture(t)
					configure(t, &fixture)
					fixture.store.claimJob.Reason = reason
					tt.withdraw(fixture.apps)

					_, _, err := fixture.service.CompleteNextIssuanceJob(context.Background(), "worker-1")
					if slices.Contains(tt.allowed, reason) {
						if err != nil || len(fixture.store.storeMaterialCalls) != 1 {
							t.Fatalf("err = %v, stored = %d", err, len(fixture.store.storeMaterialCalls))
						}
						return
					}
					if err == nil || len(fixture.store.failJobCalls) != 1 {
						t.Fatalf("err = %v, fail job calls = %#v", err, fixture.store.failJobCalls)
					}
					if call := fixture.store.failJobCalls[0]; call.FailureCode != tt.code || call.Retryable != tt.retryable {
						t.Fatalf("failure = %s retryable=%v", call.FailureCode, call.Retryable)
					}
					if fixture.order.createOrderCalls != 0 || len(fixture.recorder.events) != 0 || len(fixture.vault.logins) != 0 {
						t.Fatalf("upstream work without permission: orders=%d events=%v logins=%d", fixture.order.createOrderCalls, fixture.recorder.events, len(fixture.vault.logins))
					}
				})
			}
		}
	}
}

// Revocation and DNS cleanup only take something back, so they must also run
// for an Application without any permission.
func TestRevocationAndCleanupDoNotCheckApplicationPermission(t *testing.T) {
	for _, reason := range []certificates.JobReason{certificates.JobReasonRevocationRetry, certificates.JobReasonDNSCleanup} {
		t.Run(string(reason), func(t *testing.T) {
			fixture := newIssuanceWorkerFixture(t)
			configureSuccessfulIssuance(t, &fixture)
			fixture.store.claimJob.Reason = reason
			fixture.store.listVersions = []certificates.CertificateVersion{revokedVersionWithCert(t, fixture.version.ID, 1)}
			fixture.apps.err = storage.ErrNoRows

			job, _, err := fixture.service.CompleteNextIssuanceJob(context.Background(), "worker-1")
			if err != nil || job.Status != certificates.JobStatusSucceeded {
				t.Fatalf("job status = %s, err = %v", job.Status, err)
			}
			if fixture.apps.calls != 0 {
				t.Fatalf("application store calls = %d", fixture.apps.calls)
			}
		})
	}
}

// signTestCertificate makes a certificate for key. Without a parent it is a
// self-signed root. Without names it is a CA certificate.
func signTestCertificate(t *testing.T, serial int64, subject string, key *ecdsa.PrivateKey, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, names ...string) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: subject}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: len(names) == 0, IsCA: len(names) == 0,
	}
	if parent == nil {
		parent = template
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestVerifyACMEChainNeedsOneIssuerOfLeaf(t *testing.T) {
	rootKey, intermediateKey, leafKey := newECDSATestKey(t), newECDSATestKey(t), newECDSATestKey(t)
	root := signTestCertificate(t, 1, "root", rootKey, nil, rootKey)
	// A CA can renew an intermediate with the same name and key, and the Vault
	// ACME server then sends both.
	oldIntermediate := signTestCertificate(t, 2, "intermediate", intermediateKey, root, rootKey)
	newIntermediate := signTestCertificate(t, 3, "intermediate", intermediateKey, root, rootKey)
	leaf := signTestCertificate(t, 4, "api.example.com", leafKey, newIntermediate, intermediateKey, "API.example.com", "*.example.com")
	names := []string{"*.example.com", "api.example.com"}
	for name, tt := range map[string]struct {
		rest []*x509.Certificate
		ok   bool
	}{
		"up to the root":           {rest: []*x509.Certificate{newIntermediate, root}, ok: true},
		"renewed intermediate":     {rest: []*x509.Certificate{newIntermediate, oldIntermediate, root}, ok: true},
		"another order":            {rest: []*x509.Certificate{root, oldIntermediate}, ok: true},
		"no issuer of the leaf":    {rest: []*x509.Certificate{root}},
		"leaf twice and no issuer": {rest: []*x509.Certificate{leaf}},
	} {
		chain := [][]byte{leaf.Raw}
		for _, cert := range tt.rest {
			chain = append(chain, cert.Raw)
		}
		if err := verifyACMEChain(chain, leafKey.Public(), names, time.Now()); (err == nil) != tt.ok {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

// A refused chain costs a certificate of the CA in each attempt.
func TestACMEIssuanceStoresChainWithRenewedIntermediate(t *testing.T) {
	fixture := newIssuanceWorkerFixture(t)
	configureSuccessfulIssuance(t, &fixture)
	topKey := newECDSATestKey(t)
	top := signTestCertificate(t, 9, "top", topKey, nil, topKey)
	fixture.order.mutateChain = func(c *testChain) {
		issuer, err := x509.ParseCertificate(c.issuers[0])
		if err != nil {
			t.Fatal(err)
		}
		c.issuers = nil
		for serial := range int64(2) {
			template := &x509.Certificate{
				SerialNumber: big.NewInt(10 + serial), Subject: issuer.Subject, NotBefore: issuer.NotBefore, NotAfter: issuer.NotAfter,
				KeyUsage: issuer.KeyUsage, BasicConstraintsValid: true, IsCA: true,
			}
			der, err := x509.CreateCertificate(rand.Reader, template, top, issuer.PublicKey, topKey)
			if err != nil {
				t.Fatal(err)
			}
			c.issuers = append(c.issuers, der)
		}
		c.issuers = append(c.issuers, top.Raw)
	}
	if _, _, err := fixture.service.CompleteNextIssuanceJob(context.Background(), "worker-1"); err != nil {
		t.Fatal(err)
	}
	if fixture.order.finalizeCalls != 1 || len(fixture.store.storeMaterialCalls) != 1 {
		t.Fatalf("finalized orders = %d, stored = %d", fixture.order.finalizeCalls, len(fixture.store.storeMaterialCalls))
	}
	if chain := parseTestPEMCertificates(t, fixture.store.storeMaterialCalls[0].ChainPEM); len(chain) != 3 {
		t.Fatalf("stored chain has %d certificates, want all 3", len(chain))
	}
}
