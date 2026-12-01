package integration

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"sort"
	"testing"
	"time"

	"github.com/torob/certhub/internal/vaultpki"
	"github.com/torob/certhub/test/vaultpkitest"
)

// TestExternalVaultPKISignVerifyAndRevoke runs the Certhub Vault client
// against a real Vault dev server with the PKI design layout. The script
// scripts/check-external-vault.sh starts Vault. A local TLS reverse proxy
// stands in for the Vault VM proxy, because the client accepts only https.
func TestExternalVaultPKISignVerifyAndRevoke(t *testing.T) {
	if os.Getenv("CERTHUB_EXTERNAL_VAULT") != "1" {
		t.Skip("set CERTHUB_EXTERNAL_VAULT=1 (scripts/check-external-vault.sh) to run the Vault PKI validation")
	}
	vaultAddr := requiredExternalEnv(t, "CERTHUB_EXTERNAL_VAULT_ADDR")
	rootToken := requiredExternalEnv(t, "CERTHUB_EXTERNAL_VAULT_TOKEN")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	admin := vaultpkitest.Admin{HTTP: &http.Client{Timeout: 30 * time.Second}, Address: vaultAddr, Token: rootToken}
	if err := admin.WaitReady(ctx, 60*time.Second); err != nil {
		t.Fatal(err)
	}
	layout := vaultpkitest.DefaultLayout("torob-app.example", []string{"*.torob-app.example", "api.torob-app.example"})
	pki, err := admin.Setup(ctx, layout)
	if err != nil {
		t.Fatal(err)
	}

	target, _ := url.Parse(vaultAddr)
	front := httptest.NewTLSServer(httputil.NewSingleHostReverseProxy(target))
	defer front.Close()
	client := vaultpki.NewClient(front.Client())

	// A wrong secret_id is refused, not retried.
	if _, err := client.Login(ctx, front.URL, "approle", vaultpki.Credentials{RoleID: pki.RoleID, SecretID: "wrong-secret-id"}); !vaultpki.IsRejected(err) {
		t.Fatalf("wrong secret_id: err = %v", err)
	}
	token, err := client.Login(ctx, front.URL, "approle", vaultpki.Credentials{RoleID: pki.RoleID, SecretID: pki.SecretID})
	if err != nil {
		t.Fatal(err)
	}

	names := []string{"*.torob-app.example", "api.torob-app.example"}
	sort.Strings(names)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	result, err := client.Sign(ctx, vaultpki.SignRequest{Address: front.URL, Token: token, Mount: layout.IntermediateMount, Role: layout.Role, CSRPEM: csrPEM(t, key, names), CommonName: names[0], AltNames: names})
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	chain, err := vaultpki.VerifySignedLeaf(vaultpki.VerifyParams{CertificatePEM: result.CertificatePEM, IssuingCAPEM: result.IssuingCAPEM, PublicKey: key.Public(), DNSNames: names, Now: time.Now()})
	if err != nil {
		t.Fatalf("Vault leaf fails the Certhub chain check: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM([]byte(pki.RootPEM))
	intermediates := x509.NewCertPool()
	intermediates.AddCert(chain.Intermediate)
	if _, err := chain.Leaf.Verify(x509.VerifyOptions{DNSName: "www.torob-app.example", Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		t.Fatalf("leaf does not chain to the root: %v", err)
	}
	if chain.Leaf.NotAfter.Sub(chain.Leaf.NotBefore) > 31*24*time.Hour {
		t.Fatalf("leaf lifetime = %s, want the 720h role ttl", chain.Leaf.NotAfter.Sub(chain.Leaf.NotBefore))
	}
	for _, chainPEM := range result.CAChainPEM {
		block, _ := pem.Decode([]byte(chainPEM))
		if cert, err := x509.ParseCertificate(block.Bytes); err == nil && cert.IsCA && cert.CheckSignatureFrom(cert) == nil {
			t.Fatal("ca_chain holds the root; the intermediate mount must not hold the root")
		}
	}

	// The role refuses a name outside its list and an RSA key.
	if _, err := client.Sign(ctx, vaultpki.SignRequest{Address: front.URL, Token: token, Mount: layout.IntermediateMount, Role: layout.Role, CSRPEM: csrPEM(t, key, []string{"other.torob-app.example"}), CommonName: "other.torob-app.example", AltNames: []string{"other.torob-app.example"}}); !vaultpki.IsRejected(err) {
		t.Fatalf("name outside the role: err = %v", err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Sign(ctx, vaultpki.SignRequest{Address: front.URL, Token: token, Mount: layout.IntermediateMount, Role: layout.Role, CSRPEM: csrPEM(t, rsaKey, []string{"api.torob-app.example"}), CommonName: "api.torob-app.example", AltNames: []string{"api.torob-app.example"}}); !vaultpki.IsRejected(err) {
		t.Fatalf("RSA key: err = %v", err)
	}

	serial := vaultpki.FormatSerial(chain.Leaf.SerialNumber)
	if err := client.Revoke(ctx, front.URL, token, layout.IntermediateMount, serial); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if revokedAt, err := admin.RevocationTime(ctx, layout.IntermediateMount, serial); err != nil || revokedAt == 0 {
		t.Fatalf("Vault does not show %s as revoked: %d, %v", serial, revokedAt, err)
	}
	if err := client.RevokeSelf(ctx, front.URL, token); err != nil {
		t.Fatalf("revoke-self: %v", err)
	}
	if _, err := client.Sign(ctx, vaultpki.SignRequest{Address: front.URL, Token: token, Mount: layout.IntermediateMount, Role: layout.Role, CSRPEM: csrPEM(t, key, names), CommonName: names[0], AltNames: names}); !vaultpki.IsRejected(err) {
		t.Fatalf("a revoked token still signs: err = %v", err)
	}
}

func csrPEM(t *testing.T, key crypto.Signer, names []string) string {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: names[0]}, DNSNames: names}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}
