package config

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTLSCertificateLoaderRejectsUnusableCertificates(t *testing.T) {
	tests := map[string]struct {
		hostname  string
		dnsNames  []string
		notBefore time.Time
		notAfter  time.Time
	}{
		"expired": {
			hostname:  "certhub.example.com",
			dnsNames:  []string{"certhub.example.com"},
			notBefore: time.Now().Add(-2 * time.Hour),
			notAfter:  time.Now().Add(-time.Hour),
		},
		"not_yet_valid": {
			hostname:  "certhub.example.com",
			dnsNames:  []string{"certhub.example.com"},
			notBefore: time.Now().Add(time.Hour),
			notAfter:  time.Now().Add(2 * time.Hour),
		},
		"wrong_hostname": {
			hostname:  "certhub.example.com",
			dnsNames:  []string{"other.example.com"},
			notBefore: time.Now().Add(-time.Hour),
			notAfter:  time.Now().Add(time.Hour),
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			certFile, keyFile := writeTLSMaterial(t, tc.dnsNames, tc.notBefore, tc.notAfter)
			_, err := NewTLSCertificateLoader(&Config{
				Server: ServerConfig{PublicHostname: tc.hostname},
				TLS:    TLSConfig{CertFile: certFile, KeyFile: keyFile},
			})
			if err == nil {
				t.Fatalf("NewTLSCertificateLoader() succeeded")
			}
			if !errors.Is(err, errTLSCertInvalid) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestTLSCertificateLoaderRetainsLastGoodButReadinessReportsReloadFailure(t *testing.T) {
	certFile, keyFile := writeTLSMaterial(t, []string{"certhub.example.com"}, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	loader, err := NewTLSCertificateLoader(&Config{
		Server: ServerConfig{PublicHostname: "certhub.example.com"},
		TLS:    TLSConfig{CertFile: certFile, KeyFile: keyFile},
	})
	if err != nil {
		t.Fatalf("NewTLSCertificateLoader() error = %v", err)
	}
	if err := loader.ReadinessError(); err != nil {
		t.Fatalf("initial readiness error = %v", err)
	}

	writeTLSMaterialAt(t, certFile, keyFile, []string{"other.example.com"}, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))

	cert, err := loader.GetCertificate(nil)
	if err != nil {
		t.Fatalf("GetCertificate() did not retain last-good certificate: %v", err)
	}
	if cert == nil || cert.Leaf == nil || cert.Leaf.DNSNames[0] != "certhub.example.com" {
		t.Fatalf("current certificate = %#v", cert)
	}
	err = loader.ReadinessError()
	if err == nil {
		t.Fatalf("ReadinessError() succeeded after invalid reload")
	}
	if !errors.Is(err, errTLSCertInvalid) {
		t.Fatalf("readiness error = %v", err)
	}
}

func TestTLSCertificateLoaderRejectsExpiredCurrentCertificate(t *testing.T) {
	certFile, keyFile := writeTLSMaterial(t, []string{"certhub.example.com"}, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	loader, err := NewTLSCertificateLoader(&Config{
		Server: ServerConfig{PublicHostname: "certhub.example.com"},
		TLS:    TLSConfig{CertFile: certFile, KeyFile: keyFile},
	})
	if err != nil {
		t.Fatalf("NewTLSCertificateLoader() error = %v", err)
	}

	loader.mu.Lock()
	loader.cert.Leaf.NotAfter = time.Now().Add(-time.Second)
	loader.mu.Unlock()

	if _, err := loader.GetCertificate(nil); !errors.Is(err, errTLSCertInvalid) {
		t.Fatalf("GetCertificate() error = %v", err)
	}
	if err := loader.ReadinessError(); !errors.Is(err, errTLSCertInvalid) {
		t.Fatalf("ReadinessError() error = %v", err)
	}
}

// invalidTLSPairs writes one kind of unusable pair to the two given files.
var invalidTLSPairs = map[string]struct {
	write func(t *testing.T, certFile, keyFile string)
	want  error
}{
	"expired": {want: errTLSCertInvalid, write: func(t *testing.T, certFile, keyFile string) {
		writeTLSMaterialAt(t, certFile, keyFile, []string{"certhub.example.com"}, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))
	}},
	"not valid yet": {want: errTLSCertInvalid, write: func(t *testing.T, certFile, keyFile string) {
		writeTLSMaterialAt(t, certFile, keyFile, []string{"certhub.example.com"}, time.Now().Add(time.Hour), time.Now().Add(2*time.Hour))
	}},
	"wrong hostname": {want: errTLSCertInvalid, write: func(t *testing.T, certFile, keyFile string) {
		writeTLSMaterialAt(t, certFile, keyFile, []string{"old.example.com"}, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	}},
	"mismatched key": {want: errTLSFileMismatched, write: func(t *testing.T, certFile, keyFile string) {
		writeTLSMaterialAt(t, filepath.Join(t.TempDir(), "other.pem"), keyFile, []string{"certhub.example.com"}, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
		writeTLSMaterialAt(t, certFile, filepath.Join(t.TempDir(), "other.pem"), []string{"certhub.example.com"}, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	}},
	"malformed": {want: errTLSFileMalformed, write: func(t *testing.T, certFile, keyFile string) {
		writeTestFile(t, certFile, "not a certificate\n")
		writeTestFile(t, keyFile, "not a private key\n")
	}},
	"malformed certificate without a key": {want: errTLSFileMalformed, write: func(t *testing.T, certFile, _ string) {
		writeTestFile(t, certFile, "not a certificate\n")
	}},
}

// newSyncedTLSConfig returns a config whose TLS files are the `current` files
// of the self-certificate sync, in the layout that the sync publishes.
func newSyncedTLSConfig(t *testing.T) *Config {
	t.Helper()
	outputDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(outputDir, "releases", "release-v1"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("releases", "release-v1"), filepath.Join(outputDir, "current")); err != nil {
		t.Fatal(err)
	}
	return &Config{
		Server:          ServerConfig{PublicHostname: "certhub.example.com"},
		TLS:             TLSConfig{CertFile: filepath.Join(outputDir, "current", "fullchain.pem"), KeyFile: filepath.Join(outputDir, "current", "privkey.pem")},
		SelfCertificate: SelfCertificateConfig{SyncEnabled: true, OutputDir: outputDir},
	}
}

func TestTLSCertificateLoaderStartsPendingWithAnInvalidPairOfTheSync(t *testing.T) {
	for name, pair := range invalidTLSPairs {
		t.Run(name, func(t *testing.T) {
			cfg := newSyncedTLSConfig(t)
			pair.write(t, cfg.TLS.CertFile, cfg.TLS.KeyFile)
			loader, err := NewTLSCertificateLoader(cfg)
			if err != nil {
				t.Fatalf("NewTLSCertificateLoader() error = %v; want a pending loader", err)
			}
			if !loader.Pending() {
				t.Fatal("loader must be pending")
			}
			if cert, err := loader.GetCertificate(nil); err == nil || cert != nil {
				t.Fatalf("GetCertificate() = %v, %v; an invalid pair must not be served", cert, err)
			}
			if err := loader.ReadinessError(); !errors.Is(err, pair.want) {
				t.Fatalf("ReadinessError() = %v; want %v", err, pair.want)
			}

			writeTLSMaterialAt(t, cfg.TLS.CertFile, cfg.TLS.KeyFile, []string{"certhub.example.com"}, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
			if err := loader.ReadinessError(); err != nil || loader.Pending() {
				t.Fatalf("after a valid pair: readiness = %v, pending = %v", err, loader.Pending())
			}
		})
	}
}

func TestTLSCertificateLoaderRefusesAnInvalidPairThatTheSyncCannotReplace(t *testing.T) {
	for name, pair := range invalidTLSPairs {
		for setup, configure := range map[string]func(t *testing.T, cfg *Config){
			"other files": func(t *testing.T, cfg *Config) {
				dir := t.TempDir()
				cfg.TLS = TLSConfig{CertFile: filepath.Join(dir, "fullchain.pem"), KeyFile: filepath.Join(dir, "privkey.pem")}
			},
			"sync disabled": func(_ *testing.T, cfg *Config) { cfg.SelfCertificate.SyncEnabled = false },
			"current made by hand": func(t *testing.T, cfg *Config) {
				current := filepath.Join(cfg.SelfCertificate.OutputDir, "current")
				if err := os.Remove(current); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(current, 0o700); err != nil {
					t.Fatal(err)
				}
			},
		} {
			t.Run(name+"/"+setup, func(t *testing.T) {
				cfg := newSyncedTLSConfig(t)
				configure(t, cfg)
				pair.write(t, cfg.TLS.CertFile, cfg.TLS.KeyFile)
				if loader, err := NewTLSCertificateLoader(cfg); err == nil {
					t.Fatalf("NewTLSCertificateLoader() = %#v; want an error", loader)
				}
			})
		}
	}
}

func writeTestFile(t *testing.T, name, data string) {
	t.Helper()
	if err := os.WriteFile(name, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeTLSMaterial(t *testing.T, dnsNames []string, notBefore, notAfter time.Time) (string, string) {
	t.Helper()
	dir := t.TempDir()
	certFile := filepath.Join(dir, "fullchain.pem")
	keyFile := filepath.Join(dir, "privkey.pem")
	writeTLSMaterialAt(t, certFile, keyFile, dnsNames, notBefore, notAfter)
	return certFile, keyFile
}

func writeTLSMaterialAt(t *testing.T, certFile, keyFile string, dnsNames []string, notBefore, notAfter time.Time) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		DNSNames:     dnsNames,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certFileHandle, err := os.OpenFile(certFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := pem.Encode(certFileHandle, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
		_ = certFileHandle.Close()
		t.Fatal(err)
	}
	if err := certFileHandle.Close(); err != nil {
		t.Fatal(err)
	}
	keyFileHandle, err := os.OpenFile(keyFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := pem.Encode(keyFileHandle, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}); err != nil {
		_ = keyFileHandle.Close()
		t.Fatal(err)
	}
	if err := keyFileHandle.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestTLSCertificateLoaderNilReceiverIsSafe(t *testing.T) {
	loader, err := NewTLSCertificateLoader(&Config{SelfCertificate: SelfCertificateConfig{SyncEnabled: true, OutputDir: t.TempDir()}})
	if err != nil {
		t.Fatal(err)
	}
	if loader != nil {
		t.Fatalf("loader without tls.cert_file = %#v want nil", loader)
	}
	if err := loader.ReloadIfChanged(); err != nil {
		t.Fatalf("nil loader ReloadIfChanged() = %v want nil", err)
	}
	if err := loader.ReadinessError(); err != nil {
		t.Fatalf("nil loader ReadinessError() = %v want nil", err)
	}
	if loader.TLSConfig() != nil || loader.Pending() {
		t.Fatalf("nil loader must have no TLS config and not be pending")
	}
}
