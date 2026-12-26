package operator

import (
	"bytes"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"
)

// metricsPageLife is the age up to which all clients get the same page. The
// operator counts all Certificates for a new page, and the reconciles wait for
// that, so a client that sends many requests must not start it each time.
const metricsPageLife = time.Second

type Metrics struct {
	// PerCertificate adds one certhub_operator_condition series for each
	// Certificate and condition. The endpoint has no authentication, so the
	// names of namespaces and Certificates are not exported by default.
	PerCertificate bool

	mu            sync.Mutex
	reconciles    map[string]int64
	durationCount int64
	durationSum   float64
	backendByCode map[string]int64
	secretSyncs   map[string]int64
	conditions    map[certificateMetricKey]map[string]bool

	pageMu sync.Mutex
	page   []byte
	pageAt time.Time
}

type certificateMetricKey struct {
	Namespace string
	Name      string
}

// metricConditions are the condition types that the operator sets. A user who
// can write a status can add other types to it, and those are not exported.
var metricConditions = []string{
	ConditionAccepted,
	ConditionReady,
	ConditionSecretSynced,
	ConditionAuthorizationFailed,
	ConditionIssuanceFailed,
	ConditionCertificateRevoked,
}

func NewMetrics() *Metrics {
	return &Metrics{
		reconciles:    map[string]int64{},
		backendByCode: map[string]int64{},
		secretSyncs:   map[string]int64{},
		conditions:    map[certificateMetricKey]map[string]bool{},
	}
}

func (m *Metrics) IncReconcile(result string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reconciles[result]++
}

func (m *Metrics) ObserveReconcileDuration(durationSeconds float64) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.durationCount++
	m.durationSum += durationSeconds
}

func (m *Metrics) IncBackend(code string) {
	if m == nil {
		return
	}
	if code == "" {
		code = "ok"
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.backendByCode[code]++
}

func (m *Metrics) IncSecretSync(result string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.secretSyncs[result]++
}

func (m *Metrics) SetCertificateConditions(cert *CerthubCertificate) {
	if m == nil || cert == nil {
		return
	}
	current := make(map[string]bool, len(metricConditions))
	for _, condition := range cert.Status.Conditions {
		if slices.Contains(metricConditions, condition.Type) {
			current[condition.Type] = condition.Status == ConditionTrue
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.conditions[certificateMetricKey{Namespace: cert.Metadata.Namespace, Name: cert.Metadata.Name}] = current
}

func (m *Metrics) ClearCertificateConditions(namespace, name string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.conditions, certificateMetricKey{Namespace: namespace, Name: name})
}

func (m *Metrics) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		if m == nil {
			return
		}
		// Write without the lock: a client that does not read must not stop
		// the reconciles, which count into the same metrics.
		_, _ = w.Write(m.currentPage(time.Now()))
	})
}

func (m *Metrics) currentPage(now time.Time) []byte {
	m.pageMu.Lock()
	defer m.pageMu.Unlock()
	if m.page == nil || now.Sub(m.pageAt) >= metricsPageLife {
		m.page, m.pageAt = m.render(), now
	}
	return m.page
}

func (m *Metrics) render() []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out bytes.Buffer
	for result, value := range m.reconciles {
		fmt.Fprintf(&out, "certhub_operator_reconcile_total{result=%q} %d\n", result, value)
	}
	fmt.Fprintf(&out, "certhub_operator_reconcile_duration_seconds_count %d\n", m.durationCount)
	fmt.Fprintf(&out, "certhub_operator_reconcile_duration_seconds_sum %.6f\n", m.durationSum)
	for code, value := range m.backendByCode {
		fmt.Fprintf(&out, "certhub_operator_backend_requests_total{code=%q} %d\n", code, value)
	}
	for result, value := range m.secretSyncs {
		fmt.Fprintf(&out, "certhub_operator_secret_sync_total{result=%q} %d\n", result, value)
	}
	for _, conditionType := range metricConditions {
		counts := map[bool]int{}
		for _, current := range m.conditions {
			if value, ok := current[conditionType]; ok {
				counts[value]++
			}
		}
		fmt.Fprintf(&out, "certhub_operator_certificates{condition=%q,status=%q} %d\n", conditionType, ConditionTrue, counts[true])
		fmt.Fprintf(&out, "certhub_operator_certificates{condition=%q,status=%q} %d\n", conditionType, ConditionFalse, counts[false])
	}
	if !m.PerCertificate {
		return out.Bytes()
	}
	for key, current := range m.conditions {
		for conditionType, value := range current {
			number := 0
			if value {
				number = 1
			}
			fmt.Fprintf(&out, "certhub_operator_condition{namespace=%q,name=%q,condition=%q} %d\n", key.Namespace, key.Name, conditionType, number)
		}
	}
	return out.Bytes()
}
