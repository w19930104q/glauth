package audit

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const maxHTTPQueryLimit = 1000

// HTTPHandler exposes filtered audit events over the existing GLAuth API.
type HTTPHandler struct {
	recorder *Recorder
	token    string
}

func NewHTTPHandler(recorder *Recorder, token string) *HTTPHandler {
	return &HTTPHandler{recorder: recorder, token: strings.TrimSpace(token)}
}

// RegisterHTTPRoutes registers the audit query endpoint.
func RegisterHTTPRoutes(mux *http.ServeMux, recorder *Recorder, token string) {
	h := NewHTTPHandler(recorder, token)
	mux.HandleFunc("/api/audit/events", h.ServeHTTP)
}

func (h *HTTPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !h.authorized(r) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="glauth-audit"`)
		writeJSONError(w, http.StatusUnauthorized, "invalid or missing audit API token")
		return
	}
	if h.recorder == nil || !h.recorder.Enabled() {
		writeJSONError(w, http.StatusServiceUnavailable, "authentication audit is disabled")
		return
	}

	query := r.URL.Query()
	filter := Filter{
		Account:         query.Get("account"),
		AccountContains: query.Get("account_contains"),
		Source:          query.Get("source"),
		ReasonCategory:  query.Get("reason"),
		Backend:         query.Get("backend"),
	}

	var err error
	if raw := query.Get("start"); raw != "" {
		filter.Start, err = ParseQueryTime(raw, false)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid start time: use RFC3339 or YYYY-MM-DD")
			return
		}
	}
	if raw := query.Get("end"); raw != "" {
		filter.End, err = ParseQueryTime(raw, true)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid end time: use RFC3339 or YYYY-MM-DD")
			return
		}
	}
	if raw := query.Get("success"); raw != "" {
		success, parseErr := strconv.ParseBool(raw)
		if parseErr != nil {
			writeJSONError(w, http.StatusBadRequest, "success must be true or false")
			return
		}
		filter.Success = &success
	}

	limit := 100
	if raw := query.Get("limit"); raw != "" {
		limit, err = strconv.Atoi(raw)
		if err != nil || limit <= 0 {
			writeJSONError(w, http.StatusBadRequest, "limit must be a positive integer")
			return
		}
		if limit > maxHTTPQueryLimit {
			limit = maxHTTPQueryLimit
		}
	}

	events, err := h.recorder.Query(filter)
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "audit store unavailable")
		return
	}

	// The store returns chronological order. Incident responses default to the
	// newest events first; order=asc restores append order.
	if strings.EqualFold(query.Get("order"), "asc") {
		// keep chronological order
	} else {
		for i, j := 0, len(events)-1; i < j; i, j = i+1, j-1 {
			events[i], events[j] = events[j], events[i]
		}
	}
	if len(events) > limit {
		events = events[:limit]
	}
	if events == nil {
		events = []Event{}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"events": events,
		"count":  len(events),
		"limit":  limit,
	})
}

func (h *HTTPHandler) authorized(r *http.Request) bool {
	if h.token == "" {
		// Audit records are sensitive. The operator must configure
		// [api].secretToken; the offline CLI remains available for local
		// incident response without exposing the endpoint.
		return false
	}
	provided := r.Header.Get("X-Audit-Token")
	if provided == "" {
		auth := r.Header.Get("Authorization")
		if strings.HasPrefix(auth, "Bearer ") {
			provided = strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
		}
	}
	if provided == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(h.token)) == 1
}

// ParseQueryTime accepts RFC3339 timestamps and date-only values. Date-only
// end values denote the end of that calendar day.
func ParseQueryTime(raw string, endOfDay bool) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05",
		"2006-01-02",
	}
	for _, layout := range layouts {
		parsed, err := time.Parse(layout, raw)
		if err != nil {
			continue
		}
		if layout == "2006-01-02" && endOfDay {
			return parsed.Add(24*time.Hour - time.Nanosecond), nil
		}
		return parsed, nil
	}
	return time.Time{}, strconv.ErrSyntax
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]any{"error": message})
}
