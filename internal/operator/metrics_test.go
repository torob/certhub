package operator

import (
	"bytes"
	"errors"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// stalledWriter is a client that does not read its response.
type stalledWriter struct {
	responseRecorder
	writing chan struct{}
	release chan struct{}
}

func (w *stalledWriter) Write(data []byte) (int, error) {
	close(w.writing)
	<-w.release
	return len(data), nil
}

func TestStalledMetricsClientDoesNotBlockReconciles(t *testing.T) {
	metrics := NewMetrics()
	client := &stalledWriter{
		responseRecorder: responseRecorder{header: http.Header{}},
		writing:          make(chan struct{}),
		release:          make(chan struct{}),
	}
	defer close(client.release)
	go metrics.Handler().ServeHTTP(client, nil)
	<-client.writing

	done := make(chan struct{})
	go func() {
		defer close(done)
		cert := testCertificate()
		cert.Status.Conditions = []Condition{{Type: ConditionReady, Status: ConditionTrue}}
		metrics.IncReconcile("synced")
		metrics.IncBackend("ok")
		metrics.IncSecretSync("synced")
		metrics.ObserveReconcileDuration(1)
		metrics.SetCertificateConditions(cert)
		metrics.ClearCertificateConditions("ns", "gateway")
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a client that does not read /metrics blocks the reconciles")
	}
}

// The reconciles wait while the operator counts the Certificates, so many
// requests must not count them again and again.
func TestMetricsPageIsSharedForASecond(t *testing.T) {
	metrics := NewMetrics()
	now := time.Date(2026, 6, 26, 12, 0, 0, 0, time.UTC)
	line := func() bool {
		return bytes.Contains(metrics.currentPage(now), []byte(`certhub_operator_reconcile_total{result="synced"} 1`))
	}
	if line() {
		t.Fatal("the first page has a reconcile")
	}
	metrics.IncReconcile("synced")
	now = now.Add(metricsPageLife - time.Nanosecond)
	if line() {
		t.Fatal("a new page was made before its time")
	}
	now = now.Add(time.Nanosecond)
	if !line() {
		t.Fatal("the page is older than a second")
	}
}

func TestMetricsServerBoundsClients(t *testing.T) {
	server := newMetricsServer("127.0.0.1:0", NewMetrics())
	for name, timeout := range map[string]time.Duration{
		"read header": server.ReadHeaderTimeout,
		"read":        server.ReadTimeout,
		"write":       server.WriteTimeout,
		"idle":        server.IdleTimeout,
	} {
		if timeout <= 0 || timeout > time.Minute {
			t.Errorf("%s timeout = %s; want a short limit", name, timeout)
		}
	}

	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()
	for size, want := range map[int]int{1 << 10: http.StatusOK, 16 << 10: http.StatusRequestHeaderFieldsTooLarge} {
		req, err := http.NewRequest(http.MethodGet, "http://"+listener.Addr().String()+"/metrics", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Padding", strings.Repeat("a", size))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("request with a %d byte header = %d; want %d", size, resp.StatusCode, want)
		}
	}
}

// The kubelet stops the operator when the probes get no answer.
func TestProbesWorkWhileAClientHoldsAllMetricsConnections(t *testing.T) {
	server := newMetricsServer("127.0.0.1:0", NewMetrics())
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()
	var held []net.Conn
	for range metricsMaxConnections + 10 {
		conn, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		held = append(held, conn)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get("http://" + listener.Addr().String() + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("probe = %s", resp.Status)
	}
	_ = held[0].SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := held[0].Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the oldest connection is still open: %v", err)
	}
}

func TestMetricsCountConditionsWithoutNames(t *testing.T) {
	metrics := NewMetrics()
	for name, ready := range map[string]string{"first": ConditionTrue, "second": ConditionTrue, "third": ConditionFalse} {
		cert := testCertificate()
		cert.Metadata.Name = name
		cert.Status.Conditions = []Condition{
			{Type: ConditionReady, Status: ready},
			{Type: "tenant-secret", Status: ConditionTrue},
		}
		metrics.SetCertificateConditions(cert)
	}

	lines := metricLines(metrics)
	for _, want := range []string{
		`certhub_operator_certificates{condition="Ready",status="True"} 2`,
		`certhub_operator_certificates{condition="Ready",status="False"} 1`,
		`certhub_operator_certificates{condition="IssuanceFailed",status="True"} 0`,
	} {
		if !slices.Contains(lines, want) {
			t.Errorf("missing %s in %q", want, lines)
		}
	}
	for _, line := range lines {
		if strings.Contains(line, "namespace=") || strings.Contains(line, "name=") || strings.Contains(line, "tenant-secret") {
			t.Errorf("default metrics name a Certificate: %s", line)
		}
	}

	metrics.PerCertificate = true
	lines = metricLines(metrics)
	if want := `certhub_operator_condition{namespace="ns",name="third",condition="Ready"} 0`; !slices.Contains(lines, want) {
		t.Errorf("missing %s in %q", want, lines)
	}
	for _, line := range lines {
		if strings.Contains(line, "tenant-secret") {
			t.Errorf("metrics export a condition that the operator does not set: %s", line)
		}
	}

	metrics.ClearCertificateConditions("ns", "third")
	if want := `certhub_operator_certificates{condition="Ready",status="False"} 0`; !slices.Contains(metricLines(metrics), want) {
		t.Errorf("missing %s after the Certificate is gone", want)
	}
}

func TestRuntimeExportsPerCertificateMetricsOnlyWhenEnabled(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		cert := runtimeTestCertificate("ns", "gateway", "uid-1", "gateway.example.com")
		kube := newFakeKube()
		kube.put("ADDED", cert)
		runtime := runtimeUnderTest(kube, newDomainBackend(func(string) materialResponse { return materialIsCurrent }), []string{"ns"}, time.Second)
		runtime.Config.MetricsPerCertificate = enabled

		runRuntimeFor(t, runtime, 100*time.Millisecond)

		lines := metricLines(runtime.Metrics)
		if want := `certhub_operator_certificates{condition="Ready",status="True"} 1`; !slices.Contains(lines, want) {
			t.Errorf("enabled=%v: missing %s in %q", enabled, want, lines)
		}
		if got := slices.Contains(lines, `certhub_operator_condition{namespace="ns",name="gateway",condition="Ready"} 1`); got != enabled {
			t.Errorf("enabled=%v: metrics name the Certificate = %v", enabled, got)
		}
	}
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}
