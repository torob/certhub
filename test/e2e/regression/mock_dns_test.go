package regression

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// txtStore holds the TXT records of all mocked DNS providers. Each change is
// copied to pebble-challtestsrv, which answers the DNS queries of Pebble and of
// the Certhub propagation check.
type txtStore struct {
	mu             sync.Mutex
	records        map[string]txtRecord
	nextID         int
	challtestsrv   string
	syncErrors     []string
	createdRecords int
	deletedRecords int
}

type txtRecord struct {
	ID       string
	Provider string
	Zone     string
	FQDN     string
	Value    string
}

func newTXTStore(challtestsrvURL string) *txtStore {
	return &txtStore{records: map[string]txtRecord{}, challtestsrv: strings.TrimRight(challtestsrvURL, "/")}
}

func (s *txtStore) add(provider, zone, fqdn, value string) txtRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextID++
	record := txtRecord{ID: fmt.Sprintf("%s-rec-%d", provider, s.nextID), Provider: provider, Zone: zone, FQDN: strings.ToLower(strings.TrimSuffix(fqdn, ".")), Value: value}
	s.records[record.ID] = record
	s.createdRecords++
	s.syncHostLocked(record.FQDN)
	return record
}

func (s *txtStore) remove(provider, id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	record, ok := s.records[id]
	if !ok || record.Provider != provider {
		return false
	}
	delete(s.records, id)
	s.deletedRecords++
	s.syncHostLocked(record.FQDN)
	return true
}

func (s *txtStore) list(provider, zone string) []txtRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []txtRecord
	for _, record := range s.records {
		if record.Provider == provider && record.Zone == zone {
			out = append(out, record)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (s *txtStore) listAll(provider string) []txtRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []txtRecord
	for _, record := range s.records {
		if record.Provider == provider {
			out = append(out, record)
		}
	}
	return out
}

func (s *txtStore) snapshot() (remaining []txtRecord, created, deleted int, syncErrors []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, record := range s.records {
		remaining = append(remaining, record)
	}
	return remaining, s.createdRecords, s.deletedRecords, append([]string(nil), s.syncErrors...)
}

// syncHostLocked replaces the challtestsrv values of one host with the values
// in the store.
func (s *txtStore) syncHostLocked(fqdn string) {
	host := fqdn + "."
	if err := challtestsrvPost(s.challtestsrv+"/clear-txt", map[string]string{"host": host}); err != nil {
		s.syncErrors = append(s.syncErrors, err.Error())
		return
	}
	for _, record := range s.records {
		if record.FQDN != fqdn {
			continue
		}
		if err := challtestsrvPost(s.challtestsrv+"/set-txt", map[string]string{"host": host, "value": record.Value}); err != nil {
			s.syncErrors = append(s.syncErrors, err.Error())
		}
	}
}

func challtestsrvPost(url string, body any) error {
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Post(url, "application/json", bytes.NewReader(data))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("challtestsrv %s returned %d", url, resp.StatusCode)
	}
	return nil
}

// dnsMockStats counts the requests that one mock got.
type dnsMockStats struct {
	mu           sync.Mutex
	requests     int
	authFailures int
}

func (s *dnsMockStats) record(authorized bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests++
	if !authorized {
		s.authFailures++
	}
}

func (s *dnsMockStats) counts() (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requests, s.authFailures
}

// cloudflareMock implements the Cloudflare v4 API calls that
// internal/dnsproviders/cloudflare.go makes.
type cloudflareMock struct {
	token string
	zones map[string]string // zone name -> zone ID
	store *txtStore
	stats dnsMockStats

	failMu sync.Mutex
	// failDeletesFor makes DELETE fail with 500 for TXT records whose name
	// contains this text. Empty means no failure.
	failDeletesFor string
}

func (m *cloudflareMock) setFailDeletesFor(text string) {
	m.failMu.Lock()
	defer m.failMu.Unlock()
	m.failDeletesFor = text
}

func (m *cloudflareMock) deleteFails(id string) bool {
	m.failMu.Lock()
	text := m.failDeletesFor
	m.failMu.Unlock()
	if text == "" {
		return false
	}
	for _, record := range m.store.listAll("cloudflare") {
		if record.ID == id && strings.Contains(record.FQDN, text) {
			return true
		}
	}
	return false
}

func (m *cloudflareMock) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	authorized := r.Header.Get("Authorization") == "Bearer "+m.token
	m.stats.record(authorized)
	if !authorized {
		writeMockJSON(w, http.StatusForbidden, map[string]any{"success": false, "errors": []map[string]any{{"code": 10000, "message": "Authentication error"}}})
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/client/v4")
	parts := strings.Split(strings.Trim(path, "/"), "/")
	switch {
	case r.Method == http.MethodGet && len(parts) == 1 && parts[0] == "zones":
		name := r.URL.Query().Get("name")
		var result []map[string]any
		for zone, id := range m.zones {
			if name == "" || name == zone {
				result = append(result, map[string]any{"id": id, "name": zone})
			}
		}
		sort.Slice(result, func(i, j int) bool { return result[i]["name"].(string) < result[j]["name"].(string) })
		writeMockJSON(w, http.StatusOK, map[string]any{"success": true, "result": result, "result_info": map[string]any{"page": 1, "total_pages": 1}})
	case len(parts) >= 3 && parts[0] == "zones" && parts[2] == "dns_records":
		zone, ok := m.zoneByID(parts[1])
		if !ok {
			writeMockJSON(w, http.StatusNotFound, map[string]any{"success": false})
			return
		}
		switch {
		case r.Method == http.MethodGet && len(parts) == 3:
			name := strings.TrimSuffix(strings.ToLower(r.URL.Query().Get("name")), ".")
			var result []map[string]any
			for _, record := range m.store.list("cloudflare", zone) {
				if name == "" || record.FQDN == name {
					result = append(result, map[string]any{"id": record.ID, "type": "TXT", "name": record.FQDN, "content": record.Value})
				}
			}
			writeMockJSON(w, http.StatusOK, map[string]any{"success": true, "result": result, "result_info": map[string]any{"page": 1, "total_pages": 1}})
		case r.Method == http.MethodPost && len(parts) == 3:
			var body struct {
				Type    string `json:"type"`
				Name    string `json:"name"`
				Content string `json:"content"`
				TTL     int    `json:"ttl"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Type != "TXT" || body.Name == "" || body.Content == "" {
				writeMockJSON(w, http.StatusBadRequest, map[string]any{"success": false})
				return
			}
			if !strings.HasSuffix(strings.ToLower(body.Name), "."+zone) {
				writeMockJSON(w, http.StatusBadRequest, map[string]any{"success": false})
				return
			}
			record := m.store.add("cloudflare", zone, body.Name, body.Content)
			writeMockJSON(w, http.StatusOK, map[string]any{"success": true, "result": map[string]any{"id": record.ID, "type": "TXT", "name": record.FQDN, "content": record.Value}})
		case r.Method == http.MethodDelete && len(parts) == 4:
			if m.deleteFails(parts[3]) {
				writeMockJSON(w, http.StatusInternalServerError, map[string]any{"success": false})
				return
			}
			if !m.store.remove("cloudflare", parts[3]) {
				writeMockJSON(w, http.StatusNotFound, map[string]any{"success": false})
				return
			}
			writeMockJSON(w, http.StatusOK, map[string]any{"success": true, "result": map[string]any{"id": parts[3]}})
		default:
			writeMockJSON(w, http.StatusNotFound, map[string]any{"success": false})
		}
	default:
		writeMockJSON(w, http.StatusNotFound, map[string]any{"success": false})
	}
}

func (m *cloudflareMock) zoneByID(id string) (string, bool) {
	for zone, zoneID := range m.zones {
		if zoneID == id {
			return zone, true
		}
	}
	return "", false
}

// arvanCloudMock implements the ArvanCloud CDN v4 API calls that
// internal/dnsproviders/arvancloud.go makes.
type arvanCloudMock struct {
	apiKey string
	zones  []string
	store  *txtStore
	stats  dnsMockStats
}

func (m *arvanCloudMock) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	authorized := r.Header.Get("Authorization") == m.apiKey
	m.stats.record(authorized)
	if !authorized {
		writeMockJSON(w, http.StatusUnauthorized, map[string]any{"message": "Unauthenticated."})
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/cdn/4.0")
	parts := strings.Split(strings.Trim(path, "/"), "/")
	meta := map[string]any{"current_page": 1, "last_page": 1}
	switch {
	case r.Method == http.MethodGet && len(parts) == 1 && parts[0] == "domains":
		var data []map[string]any
		for _, zone := range m.zones {
			data = append(data, map[string]any{"domain": zone, "name": zone})
		}
		writeMockJSON(w, http.StatusOK, map[string]any{"data": data, "meta": meta})
	case len(parts) >= 3 && parts[0] == "domains" && parts[2] == "dns-records":
		zone := strings.ToLower(parts[1])
		if !m.hasZone(zone) {
			writeMockJSON(w, http.StatusNotFound, map[string]any{"message": "domain not found"})
			return
		}
		switch {
		case r.Method == http.MethodGet && len(parts) == 3:
			var data []map[string]any
			for _, record := range m.store.list("arvancloud", zone) {
				data = append(data, map[string]any{"id": record.ID, "type": "txt", "name": relativeName(record.FQDN, zone), "value": map[string]any{"text": record.Value}})
			}
			writeMockJSON(w, http.StatusOK, map[string]any{"data": data, "meta": meta})
		case r.Method == http.MethodPost && len(parts) == 3:
			var body struct {
				Type  string `json:"type"`
				Name  string `json:"name"`
				Value struct {
					Text string `json:"text"`
				} `json:"value"`
				TTL int `json:"ttl"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Type != "txt" || body.Name == "" || body.Value.Text == "" {
				writeMockJSON(w, http.StatusUnprocessableEntity, map[string]any{"message": "invalid record"})
				return
			}
			fqdn := zone
			if body.Name != "@" {
				fqdn = strings.ToLower(body.Name) + "." + zone
			}
			record := m.store.add("arvancloud", zone, fqdn, body.Value.Text)
			writeMockJSON(w, http.StatusCreated, map[string]any{"data": map[string]any{"id": record.ID, "type": "txt", "name": body.Name, "value": map[string]any{"text": record.Value}}})
		case r.Method == http.MethodDelete && len(parts) == 4:
			if !m.store.remove("arvancloud", parts[3]) {
				writeMockJSON(w, http.StatusNotFound, map[string]any{"message": "record not found"})
				return
			}
			writeMockJSON(w, http.StatusOK, map[string]any{"message": "DNS record deleted"})
		default:
			writeMockJSON(w, http.StatusNotFound, map[string]any{"message": "not found"})
		}
	default:
		writeMockJSON(w, http.StatusNotFound, map[string]any{"message": "not found"})
	}
}

func (m *arvanCloudMock) hasZone(zone string) bool {
	for _, z := range m.zones {
		if z == zone {
			return true
		}
	}
	return false
}

func relativeName(fqdn, zone string) string {
	if fqdn == zone {
		return "@"
	}
	return strings.TrimSuffix(fqdn, "."+zone)
}

func writeMockJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
