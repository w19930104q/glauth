package audit

import (
	"net"
	"strings"
	"time"
)

// Failure reason categories are stable, machine-readable values. They never
// carry backend error text or the supplied credential.
const (
	ReasonInvalidCredentials      = "invalid_credentials"
	ReasonInvalidPassword         = "invalid_password"
	ReasonAccountNotFound         = "account_not_found"
	ReasonAccountDisabled         = "account_disabled"
	ReasonInvalidBindDN           = "invalid_bind_dn"
	ReasonUnauthenticatedBind     = "unauthenticated_bind"
	ReasonSecondFactorFailed      = "second_factor_failed"
	ReasonRateLimited             = "source_rate_limited"
	ReasonBackendError            = "backend_error"
	ReasonSessionError            = "session_error"
	ReasonVerifierError           = "credential_verifier_error"
	ReasonCredentialNotConfigured = "credential_not_configured"
	ReasonGroupMembershipMismatch = "group_membership_mismatch"
	ReasonAppAuthenticationFailed = "app_authentication_failed"
	ReasonUnknown                 = "unknown"
	AccountAnonymous              = "anonymous"
)

const maxFieldLength = 1024

// Event is one authentication/bind attempt.
type Event struct {
	ID             uint64    `json:"id"`
	Time           time.Time `json:"time"`
	Account        string    `json:"account"`
	BindDN         string    `json:"bind_dn,omitempty"`
	Source         string    `json:"source"`
	SourcePort     int       `json:"source_port,omitempty"`
	Backend        string    `json:"backend,omitempty"`
	Success        bool      `json:"success"`
	ReasonCategory string    `json:"reason_category,omitempty"`
	LDAPResultCode int       `json:"ldap_result_code,omitempty"`
}

// Filter selects events by the fields an incident investigator normally has.
type Filter struct {
	Account         string
	AccountContains string
	Source          string
	Start           time.Time
	End             time.Time
	Success         *bool
	ReasonCategory  string
	Backend         string
	Limit           int
}

// SourceAddress returns the IP address portion of a net.Conn remote address.
// For unusual address forms it falls back to the complete address.
func SourceAddress(remoteAddr string) (string, int) {
	host, portText, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return truncateField(remoteAddr), 0
	}
	port := 0
	for _, r := range portText {
		if r < '0' || r > '9' {
			port = 0
			break
		}
		port = port*10 + int(r-'0')
	}
	return truncateField(host), port
}

// NormalizeAccount extracts the login identity from common LDAP bind DN forms.
// The raw DN is retained separately in Event.BindDN.
func NormalizeAccount(bindDN string, nameFormats []string) string {
	dn := strings.TrimSpace(bindDN)
	if dn == "" {
		return AccountAnonymous
	}
	lower := strings.ToLower(dn)

	// UPN / email-style login.
	if strings.Contains(lower, "@") && !strings.Contains(lower, "=") {
		return truncateField(dn)
	}

	// DOMAIN\user logon form.
	if !strings.Contains(lower, "=") && strings.Contains(lower, `\`) {
		if parts := strings.Split(lower, `\`); len(parts) > 0 {
			return truncateField(parts[len(parts)-1])
		}
	}
	if !strings.Contains(lower, "=") {
		return truncateField(dn)
	}

	rdn := firstRDN(dn)
	values := splitAVAs(rdn)
	for _, ava := range values {
		eq := strings.IndexByte(ava, '=')
		if eq <= 0 {
			continue
		}
		attr := strings.ToLower(strings.TrimSpace(ava[:eq]))
		value := unescapeRDNValue(strings.TrimSpace(ava[eq+1:]))
		if value == "" {
			continue
		}
		if attr == "cn" || attr == "uid" || attr == "samaccountname" || attr == "userprincipalname" || attr == "mail" {
			return truncateField(value)
		}
		for _, format := range nameFormats {
			if strings.EqualFold(attr, strings.TrimSpace(format)) {
				return truncateField(value)
			}
		}
	}

	// Fall back to the first RDN value if its attribute is not in the known
	// identity allow-list. This keeps querying by the supplied account usable
	// for custom schemas while Event.BindDN preserves the exact request.
	if len(values) > 0 {
		if eq := strings.IndexByte(values[0], '='); eq >= 0 {
			return truncateField(unescapeRDNValue(strings.TrimSpace(values[0][eq+1:])))
		}
	}
	return truncateField(dn)
}

func firstRDN(dn string) string {
	for i := 0; i < len(dn); i++ {
		if dn[i] == '\\' {
			i++
			continue
		}
		if dn[i] == ',' {
			return dn[:i]
		}
	}
	return dn
}

func splitAVAs(rdn string) []string {
	var avas []string
	start := 0
	for i := 0; i < len(rdn); i++ {
		if rdn[i] == '\\' {
			i++
			continue
		}
		if rdn[i] == '+' {
			avas = append(avas, rdn[start:i])
			start = i + 1
		}
	}
	avas = append(avas, rdn[start:])
	return avas
}

func unescapeRDNValue(value string) string {
	if !strings.Contains(value, `\`) {
		return value
	}
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		if value[i] == '\\' && i+1 < len(value) {
			i++
			b.WriteByte(value[i])
			continue
		}
		b.WriteByte(value[i])
	}
	return b.String()
}

func truncateField(value string) string {
	if len(value) <= maxFieldLength {
		return value
	}
	return value[:maxFieldLength] + "…"
}
