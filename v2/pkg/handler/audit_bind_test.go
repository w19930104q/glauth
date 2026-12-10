package handler

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/glauth/glauth/v2/internal/audit"
	"github.com/glauth/glauth/v2/pkg/config"
	"github.com/glauth/ldap"
)

func TestConfigBackendBindAuditRecordsFieldsAndNeverPasswords(t *testing.T) {
	correctPassword := "correct-audit-password"
	wrongPassword := "wrong-audit-password"
	sum := sha256.Sum256([]byte(correctPassword))
	passwordHash := hex.EncodeToString(sum[:])

	cfg := &config.Config{
		Users: []config.User{
			{Name: "alice", PrimaryGroup: 5501, PassSHA256: passwordHash},
			{Name: "disabled", PrimaryGroup: 5501, PassSHA256: passwordHash, Disabled: true},
		},
	}

	auditPath := filepath.Join(t.TempDir(), "auth-audit.jsonl")
	logger := zerolog.Nop()
	recorder, err := audit.NewRecorder(audit.Config{
		Enabled:    true,
		Path:       auditPath,
		MaxRecords: 100,
		QueueSize:  64,
	}, &logger)
	if err != nil {
		t.Fatal(err)
	}

	tracer := noop.NewTracerProvider().Tracer("audit-bind-test")
	h := configHandler{
		backend: config.Backend{
			BaseDN:             "dc=example,dc=com",
			NameFormatAsArray:  []string{"cn"},
			GroupFormatAsArray: []string{"ou"},
		},
		log:       &logger,
		cfg:       cfg,
		ldohelper: NewLDAPOpsHelper(tracer, recorder),
		monitor:   disabledBindTestMonitor{},
		tracer:    tracer,
	}

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	type bindCase struct {
		bindDN      string
		password    string
		wantCode    ldap.LDAPResultCode
		wantAccount string
		wantSuccess bool
		wantReason  string
	}
	cases := []bindCase{
		{
			bindDN: "cn=alice,dc=example,dc=com", password: correctPassword,
			wantCode: ldap.LDAPResultSuccess, wantAccount: "alice", wantSuccess: true,
		},
		{
			bindDN: "cn=alice,dc=example,dc=com", password: wrongPassword,
			wantCode: ldap.LDAPResultInvalidCredentials, wantAccount: "alice",
			wantReason: audit.ReasonInvalidPassword,
		},
		{
			bindDN: "cn=ghost,dc=example,dc=com", password: "whatever",
			wantCode: ldap.LDAPResultInvalidCredentials, wantAccount: "ghost",
			wantReason: audit.ReasonAccountNotFound,
		},
		{
			bindDN: "cn=disabled,dc=example,dc=com", password: correctPassword,
			wantCode: ldap.LDAPResultInvalidCredentials, wantAccount: "disabled",
			wantReason: audit.ReasonAccountDisabled,
		},
		{
			bindDN: "cn=alice,dc=example,dc=com", password: "",
			wantCode: ldap.LDAPResultUnwillingToPerform, wantAccount: "alice",
			wantReason: audit.ReasonUnauthenticatedBind,
		},
		{
			bindDN: "", password: "",
			wantCode: ldap.LDAPResultSuccess, wantAccount: audit.AccountAnonymous, wantSuccess: true,
		},
	}

	for i, tc := range cases {
		code, _ := h.Bind(tc.bindDN, tc.password, serverConn)
		if code != tc.wantCode {
			t.Fatalf("case %d (%s): Bind code = %d, want %d", i, tc.bindDN, code, tc.wantCode)
		}
	}

	if err := recorder.Close(); err != nil {
		t.Fatal(err)
	}

	events, err := audit.QueryFile(auditPath, audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != len(cases) {
		t.Fatalf("recorded %d audit events, want %d: %+v", len(events), len(cases), events)
	}
	for i, tc := range cases {
		event := events[i]
		if event.Time.IsZero() {
			t.Errorf("event %d has zero time", i)
		}
		if event.Source == "" {
			t.Errorf("event %d has empty source address", i)
		}
		if event.Account != tc.wantAccount {
			t.Errorf("event %d account = %q, want %q", i, event.Account, tc.wantAccount)
		}
		if event.Success != tc.wantSuccess {
			t.Errorf("event %d success = %v, want %v", i, event.Success, tc.wantSuccess)
		}
		if event.ReasonCategory != tc.wantReason {
			t.Errorf("event %d reason = %q, want %q", i, event.ReasonCategory, tc.wantReason)
		}
	}

	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if strings.Contains(text, correctPassword) || strings.Contains(text, wrongPassword) {
		t.Fatal("audit log contains a bind password or password-derived plaintext")
	}

	aliceFailures, err := audit.QueryFile(auditPath, audit.Filter{
		Account:        "alice",
		Success:        boolPtrAudit(false),
		ReasonCategory: audit.ReasonInvalidPassword,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(aliceFailures) != 1 {
		t.Fatalf("filtered alice invalid-password events = %d, want 1", len(aliceFailures))
	}
}
func boolPtrAudit(v bool) *bool { return &v }
