package handler

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/glauth/ldap"
	"github.com/rs/zerolog"
)

type fakeBindHandler struct {
	Handler
	result ldap.LDAPResultCode
	calls  int
}

func (h *fakeBindHandler) Bind(string, string, net.Conn) (ldap.LDAPResultCode, error) {
	h.calls++
	return h.result, nil
}

func bindUntil(t *testing.T, h Handler, dn string, password string, want ldap.LDAPResultCode) {
	t.Helper()

	got, err := h.Bind(dn, password, nil)
	if got != want {
		t.Fatalf("Bind(%q) result = %v, want %v (error: %v)", dn, got, want, err)
	}
}

func TestAccountLockLocksAfterFiveFailedBindsAndRejectsCorrectPassword(t *testing.T) {
	now := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	manager := NewAccountLockManager(AccountLockOptions{
		StatePath: filepath.Join(t.TempDir(), "locks.json"),
		Now:       func() time.Time { return now },
	})
	failing := WithAccountLock(&fakeBindHandler{result: ldap.LDAPResultInvalidCredentials}, manager, zerolog.Nop())

	for attempt := 1; attempt < accountLockFailureLimit; attempt++ {
		bindUntil(t, failing, "CN=Alice,DC=Example,DC=Com", "wrong", ldap.LDAPResultInvalidCredentials)
		if locked, _ := manager.IsLocked("cn=alice,dc=example,dc=com"); locked {
			t.Fatalf("account locked after %d failures, want %d", attempt, accountLockFailureLimit)
		}
	}

	bindUntil(t, failing, "CN=Alice,DC=Example,DC=Com", "wrong", ldap.LDAPResultInvalidCredentials)
	locked, until := manager.IsLocked("cn=alice,dc=example,dc=com")
	if !locked {
		t.Fatal("account is not locked after five failures")
	}
	if want := now.Add(accountLockDuration); !until.Equal(want) {
		t.Fatalf("lock expiry = %v, want %v", until, want)
	}

	successful := &fakeBindHandler{result: ldap.LDAPResultSuccess}
	lockedHandler := WithAccountLock(successful, manager, zerolog.Nop())
	result, err := lockedHandler.Bind("cn=alice,dc=example,dc=com", "correct", nil)
	if result != ldap.LDAPResultUnwillingToPerform || err != nil {
		t.Fatalf("locked correct-password Bind = (%v, %v), want UnwillingToPerform without a transport error", result, err)
	}
	if successful.calls != 0 {
		t.Fatalf("locked account reached the backend %d times", successful.calls)
	}

	if result, err := lockedHandler.Search("cn=alice,dc=example,dc=com", ldap.SearchRequest{}, nil); result.ResultCode != ldap.LDAPResultUnwillingToPerform || err == nil {
		t.Fatalf("locked Search = (%+v, %v), want UnwillingToPerform with a locked-account error", result, err)
	}
}

func TestAccountLockPersistsAcrossRestartAndExpiresAutomatically(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "locks.json")
	now := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	manager := NewAccountLockManager(AccountLockOptions{
		StatePath: statePath,
		Now:       func() time.Time { return now },
	})

	for range 5 {
		manager.RecordFailure("cn=alice,dc=example,dc=com")
	}

	data, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("lock state was not persisted: %v", err)
	}
	var file accountLockFile
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatalf("persisted lock state is invalid JSON: %v", err)
	}
	if state := file.Accounts["cn=alice,dc=example,dc=com"]; state.FailedAttempts != 5 || !state.LockedUntil.Equal(now.Add(15*time.Minute)) {
		t.Fatalf("persisted state = %+v, want five failures and a 15 minute lock", state)
	}

	restarted := NewAccountLockManager(AccountLockOptions{
		StatePath: statePath,
		Now:       func() time.Time { return now.Add(14*time.Minute + 59*time.Second) },
	})
	if locked, _ := restarted.IsLocked("cn=alice,dc=example,dc=com"); !locked {
		t.Fatal("lock did not survive restart")
	}

	expired := NewAccountLockManager(AccountLockOptions{
		StatePath: statePath,
		Now:       func() time.Time { return now.Add(15 * time.Minute) },
	})
	successful := &fakeBindHandler{result: ldap.LDAPResultSuccess}
	h := WithAccountLock(successful, expired, zerolog.Nop())
	bindUntil(t, h, "cn=alice,dc=example,dc=com", "correct", ldap.LDAPResultSuccess)
	if successful.calls != 1 {
		t.Fatalf("backend calls after lock expiry = %d, want 1", successful.calls)
	}
	if locked, _ := expired.IsLocked("cn=alice,dc=example,dc=com"); locked {
		t.Fatal("lock did not expire automatically")
	}
}

func TestAccountLockRecordsConcurrentFailuresExactly(t *testing.T) {
	manager := NewAccountLockManager(AccountLockOptions{
		StatePath: filepath.Join(t.TempDir(), "locks.json"),
	})

	const attempts = accountLockFailureLimit
	var start sync.WaitGroup
	var done sync.WaitGroup
	start.Add(1)
	done.Add(attempts)
	for range attempts {
		go func() {
			defer done.Done()
			start.Wait()
			manager.RecordFailure("cn=alice,dc=example,dc=com")
		}()
	}

	start.Done()
	done.Wait()

	manager.mu.Lock()
	state := manager.states["cn=alice,dc=example,dc=com"]
	manager.mu.Unlock()

	if state.FailedAttempts != attempts {
		t.Fatalf("recorded failures = %d, want %d", state.FailedAttempts, attempts)
	}
	if state.LockedUntil.IsZero() {
		t.Fatal("account did not lock after concurrent failures")
	}
}

func TestSuccessfulBindResetsConsecutiveFailures(t *testing.T) {
	manager := NewAccountLockManager(AccountLockOptions{
		StatePath: filepath.Join(t.TempDir(), "locks.json"),
	})
	h := WithAccountLock(&fakeBindHandler{result: ldap.LDAPResultInvalidCredentials}, manager, zerolog.Nop())

	for range 4 {
		bindUntil(t, h, "cn=alice,dc=example,dc=com", "wrong", ldap.LDAPResultInvalidCredentials)
	}

	successful := WithAccountLock(&fakeBindHandler{result: ldap.LDAPResultSuccess}, manager, zerolog.Nop())
	bindUntil(t, successful, "cn=alice,dc=example,dc=com", "correct", ldap.LDAPResultSuccess)

	for range 4 {
		bindUntil(t, h, "cn=alice,dc=example,dc=com", "wrong", ldap.LDAPResultInvalidCredentials)
	}
	if locked, _ := manager.IsLocked("cn=alice,dc=example,dc=com"); locked {
		t.Fatal("successful bind did not reset consecutive failures")
	}
}

func TestExpiredLockStartsFreshFailureWindow(t *testing.T) {
	now := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	current := now
	manager := NewAccountLockManager(AccountLockOptions{
		StatePath: filepath.Join(t.TempDir(), "locks.json"),
		Now:       func() time.Time { return current },
	})

	for range accountLockFailureLimit {
		manager.RecordFailure("cn=alice,dc=example,dc=com")
	}
	if locked, _ := manager.IsLocked("cn=alice,dc=example,dc=com"); !locked {
		t.Fatal("account is not locked after five failures")
	}

	current = now.Add(accountLockDuration)
	if locked, _ := manager.IsLocked("cn=alice,dc=example,dc=com"); locked {
		t.Fatal("account did not unlock when the lock expired")
	}

	for attempt := 1; attempt < accountLockFailureLimit; attempt++ {
		manager.RecordFailure("cn=alice,dc=example,dc=com")
	}
	if locked, _ := manager.IsLocked("cn=alice,dc=example,dc=com"); locked {
		t.Fatal("expired lock did not start a fresh five-attempt window")
	}
}

func TestCorruptLockStateStartsWithoutLock(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "locks.json")
	if err := os.WriteFile(statePath, []byte("{not-json"), 0o600); err != nil {
		t.Fatalf("write corrupt state: %v", err)
	}

	manager := NewAccountLockManager(AccountLockOptions{StatePath: statePath})
	if locked, _ := manager.IsLocked("cn=alice,dc=example,dc=com"); locked {
		t.Fatal("corrupt lock state unexpectedly locked an account")
	}

	manager.RecordFailure("cn=alice,dc=example,dc=com")
	if data, err := os.ReadFile(statePath); err != nil || !json.Valid(data) {
		t.Fatalf("new lock state is not persisted as valid JSON (data %q, error %v)", data, err)
	}
}

func BenchmarkSuccessfulBindWithAccountLock(b *testing.B) {
	manager := NewAccountLockManager(AccountLockOptions{
		StatePath: filepath.Join(b.TempDir(), "locks.json"),
	})
	h := WithAccountLock(&fakeBindHandler{result: ldap.LDAPResultSuccess}, manager, zerolog.Nop())

	b.ResetTimer()
	for range b.N {
		if result, err := h.Bind("cn=alice,dc=example,dc=com", "correct", nil); result != ldap.LDAPResultSuccess || err != nil {
			b.Fatalf("Bind = (%v, %v), want success", result, err)
		}
	}
}
