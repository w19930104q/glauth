package audit

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNormalizeAccount(t *testing.T) {
	tests := []struct {
		name       string
		bindDN     string
		nameFormat []string
		want       string
	}{
		{name: "cn", bindDN: "cn=Alice,ou=users,dc=example,dc=com", want: "Alice"},
		{name: "uid", bindDN: "UID=alice,dc=example,dc=com", want: "alice"},
		{name: "custom format", bindDN: "employeeId=42,dc=example,dc=com", nameFormat: []string{"employeeid"}, want: "42"},
		{name: "upn", bindDN: "alice@example.com", want: "alice@example.com"},
		{name: "domain user", bindDN: `EXAMPLE\alice`, want: "alice"},
		{name: "anonymous", bindDN: "", want: AccountAnonymous},
		{name: "escaped rdn", bindDN: `cn=alice\,jr,dc=example,dc=com`, want: "alice,jr"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := NormalizeAccount(tt.bindDN, tt.nameFormat)
			if got != tt.want {
				t.Fatalf("NormalizeAccount(%q) = %q, want %q", tt.bindDN, got, tt.want)
			}
		})
	}
}

func TestStoreRetentionQueryAndRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	store, err := OpenStore(path, 5)
	if err != nil {
		t.Fatal(err)
	}

	base := time.Unix(1_700_000_000, 0).UTC()
	for i := 1; i <= 12; i++ {
		event := Event{
			Time:    base.Add(time.Duration(i) * time.Second),
			Account: "user",
			BindDN:  "cn=user,dc=example,dc=com",
			Source:  "192.0.2.10",
			Success: i%2 == 0,
			ReasonCategory: func() string {
				if i%2 == 0 {
					return ""
				}
				return ReasonInvalidPassword
			}(),
		}
		if i == 3 {
			event.Account = "bob"
		}
		if err := store.Append(event); err != nil {
			t.Fatalf("Append(%d): %v", i, err)
		}
	}

	all, err := store.Query(Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 5 {
		t.Fatalf("ring retained %d events, want 5", len(all))
	}
	if all[0].ID != 8 || all[4].ID != 12 {
		t.Fatalf("retained IDs = %d..%d, want 8..12", all[0].ID, all[4].ID)
	}

	failed, err := store.Query(Filter{Success: boolPtr(false)})
	if err != nil || len(failed) != 2 {
		t.Fatalf("failed query = %d events, err=%v; want IDs 9 and 11", len(failed), err)
	}
	if failed[0].ID != 9 || failed[1].ID != 11 {
		t.Fatalf("failed IDs = %d,%d, want 9,11", failed[0].ID, failed[1].ID)
	}

	inWindow, err := store.Query(Filter{
		Start: base.Add(10 * time.Second),
		End:   base.Add(11 * time.Second),
	})
	if err != nil || len(inWindow) != 2 || inWindow[0].ID != 10 || inWindow[1].ID != 11 {
		t.Fatalf("time window query = %+v err=%v, want IDs 10,11", inWindow, err)
	}

	bob, err := store.Query(Filter{Account: "bob"})
	if err != nil || len(bob) != 0 {
		t.Fatalf("bob should have been evicted with oldest records; got %d err=%v", len(bob), err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if lines := strings.Count(strings.TrimSpace(string(raw)), "\n") + 1; lines != 5 {
		t.Fatalf("compacted file has %d JSON lines, want 5", lines)
	}

	reopened, err := OpenStore(path, 5)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	restored, err := reopened.Query(Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(restored) != 5 || restored[0].ID != 8 || restored[4].ID != 12 {
		t.Fatalf("restored events = %d, IDs %d..%d; want newest five", len(restored), restored[0].ID, restored[4].ID)
	}
}

func TestRecorderHTTPQueryAndToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	recorder, err := NewRecorder(Config{
		Enabled:    true,
		Path:       path,
		MaxRecords: 100,
		QueueSize:  16,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	recorder.Record(Event{Time: now, Account: "alice", Source: "10.0.0.1", Success: true})
	recorder.Record(Event{
		Time:           now.Add(time.Second),
		Account:        "bob",
		Source:         "10.0.0.2",
		Success:        false,
		ReasonCategory: ReasonInvalidPassword,
	})
	if err := recorder.Close(); err != nil {
		t.Fatal(err)
	}

	handler := NewHTTPHandler(recorder, "secret-token")

	req := httptest.NewRequest(http.MethodGet, "/api/audit/events?account=alice", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("without token status = %d, want 401", rr.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/audit/events?account=alice", nil)
	req.Header.Set("Authorization", "Bearer secret-token")
	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("authorized status = %d body=%s", rr.Code, rr.Body.String())
	}
	var response struct {
		Events []Event `json:"events"`
		Count  int     `json:"count"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Count != 1 || len(response.Events) != 1 || response.Events[0].Account != "alice" {
		t.Fatalf("response = %+v", response)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/audit/events?reason=invalid_password&order=asc", nil)
	req.Header.Set("X-Audit-Token", "wrong")
	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token status = %d, want 401", rr.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/audit/events?reason=invalid_password&order=asc", nil)
	req.Header.Set("X-Audit-Token", "secret-token")
	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("reason query status = %d", rr.Code)
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Count != 1 || response.Events[0].ReasonCategory != ReasonInvalidPassword {
		t.Fatalf("reason response = %+v", response)
	}
}

func TestQueryFileDoesNotMutateAndFiltersTime(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	store, err := OpenStore(path, 100)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 10, 1, 2, 3, 0, time.UTC)
	_ = store.Append(Event{Time: start, Account: "old", Success: true})
	_ = store.Append(Event{Time: start.Add(2 * time.Hour), Account: "new", Success: false, ReasonCategory: ReasonAccountDisabled})
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	events, err := QueryFile(path, Filter{
		Start: time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC),
		End:   time.Date(2026, 12, 10, 23, 59, 59, 0, time.UTC),
	})
	if err != nil || len(events) != 2 {
		t.Fatalf("QueryFile = %d events err=%v", len(events), err)
	}
	filtered, err := QueryFile(path, Filter{ReasonCategory: ReasonAccountDisabled})
	if err != nil || len(filtered) != 1 || filtered[0].Account != "new" {
		t.Fatalf("filtered QueryFile = %+v err=%v", filtered, err)
	}
}

func boolPtr(v bool) *bool { return &v }
