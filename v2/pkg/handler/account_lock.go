package handler

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/glauth/ldap"
	"github.com/rs/zerolog"
)

const (
	accountLockFailureLimit = 5
	accountLockDuration     = 15 * time.Minute
)

type accountLockState struct {
	FailedAttempts int       `json:"failed_attempts"`
	LockedUntil    time.Time `json:"locked_until"`
}

type accountLockFile struct {
	Accounts map[string]accountLockState `json:"accounts"`
}

type AccountLockOptions struct {
	StatePath string
	Now       func() time.Time
}

type AccountLockManager struct {
	statePath string
	now       func() time.Time

	mu     sync.Mutex
	states map[string]accountLockState
}

func NewAccountLockManager(opts AccountLockOptions) *AccountLockManager {
	now := opts.Now
	if now == nil {
		now = time.Now
	}

	manager := &AccountLockManager{
		statePath: opts.StatePath,
		now:       now,
		states:    make(map[string]accountLockState),
	}
	manager.load()
	return manager
}

func (m *AccountLockManager) IsLocked(account string) (bool, time.Time) {
	if m == nil {
		return false, time.Time{}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	key := accountLockKey(account)
	state, ok := m.states[key]
	if !ok {
		return false, time.Time{}
	}

	now := m.now()
	if !state.LockedUntil.After(now) {
		if state.LockedUntil.IsZero() {
			return false, time.Time{}
		}

		// Lazy expiry keeps the next attempt available without a background job.
		delete(m.states, key)
		return false, time.Time{}
	}

	return true, state.LockedUntil
}

func (m *AccountLockManager) RecordFailure(account string) (int, time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := accountLockKey(account)
	now := m.now()
	state := m.states[key]

	if state.LockedUntil.After(now) {
		return state.FailedAttempts, state.LockedUntil
	}
	if !state.LockedUntil.IsZero() {
		// A completed lock starts a fresh five-attempt window.
		state = accountLockState{}
	}

	state.FailedAttempts++
	if state.FailedAttempts >= accountLockFailureLimit {
		state.LockedUntil = now.Add(accountLockDuration)
	}
	m.states[key] = state

	if err := m.persistLocked(); err != nil {
		// Failing to write the state file must not make authentication itself
		// unavailable. The in-memory policy remains effective for this process.
		return state.FailedAttempts, state.LockedUntil
	}
	return state.FailedAttempts, state.LockedUntil
}

func (m *AccountLockManager) RecordSuccess(account string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := accountLockKey(account)
	state, ok := m.states[key]
	if !ok {
		return
	}

	if state.LockedUntil.After(m.now()) {
		return
	}

	delete(m.states, key)
	_ = m.persistLocked()
}

func (m *AccountLockManager) load() {
	if m.statePath == "" {
		return
	}

	data, err := os.ReadFile(m.statePath)
	if err != nil {
		return
	}

	var file accountLockFile
	if err := json.Unmarshal(data, &file); err != nil || file.Accounts == nil {
		return
	}
	m.states = file.Accounts
}

func (m *AccountLockManager) persistLocked() error {
	if m.statePath == "" {
		return nil
	}

	if err := os.MkdirAll(filepath.Dir(m.statePath), 0o700); err != nil {
		return err
	}

	data, err := json.MarshalIndent(accountLockFile{Accounts: m.states}, "", "  ")
	if err != nil {
		return err
	}

	tempFile, err := os.CreateTemp(filepath.Dir(m.statePath), ".account-locks-*.tmp")
	if err != nil {
		return err
	}
	tempPath := tempFile.Name()
	if _, err := tempFile.Write(data); err != nil {
		tempFile.Close()
		_ = os.Remove(tempPath)
		return err
	}
	if err := tempFile.Chmod(0o600); err != nil {
		tempFile.Close()
		_ = os.Remove(tempPath)
		return err
	}
	if err := tempFile.Close(); err != nil {
		_ = os.Remove(tempPath)
		return err
	}
	if err := os.Rename(tempPath, m.statePath); err != nil {
		_ = os.Remove(tempPath)
		return err
	}
	return nil
}

func accountLockKey(account string) string {
	return strings.ToLower(strings.TrimSpace(account))
}

func DefaultAccountLockStatePath(configPath string) string {
	cacheDir, err := os.UserCacheDir()
	if err != nil || cacheDir == "" {
		cacheDir = filepath.Join(os.TempDir(), "glauth")
	}

	hash := sha256.Sum256([]byte(filepath.Clean(configPath)))
	return filepath.Join(cacheDir, "glauth", "account-locks-"+hex.EncodeToString(hash[:8])+".json")
}

type accountLockHandler struct {
	Handler
	manager *AccountLockManager
	log     zerolog.Logger
}

func WithAccountLock(handler Handler, manager *AccountLockManager, log zerolog.Logger) Handler {
	if manager == nil {
		return handler
	}
	return accountLockHandler{Handler: handler, manager: manager, log: log}
}

func (h accountLockHandler) Bind(bindDN, bindSimplePw string, conn net.Conn) (ldap.LDAPResultCode, error) {
	account := accountLockKey(bindDN)
	if account != "" {
		if locked, until := h.manager.IsLocked(account); locked {
			h.log.Info().Str("binddn", account).Time("locked_until", until).Msg("Bind attempt rejected: account is locked")
			return ldap.LDAPResultUnwillingToPerform, nil
		}
	}

	result, err := h.Handler.Bind(bindDN, bindSimplePw, conn)
	if account == "" {
		return result, err
	}

	if result == ldap.LDAPResultSuccess {
		h.manager.RecordSuccess(account)
	} else if result == ldap.LDAPResultInvalidCredentials {
		h.manager.RecordFailure(account)
	}

	return result, err
}

func (h accountLockHandler) Search(bindDN string, searchReq ldap.SearchRequest, conn net.Conn) (ldap.ServerSearchResult, error) {
	account := accountLockKey(bindDN)
	if account != "" {
		if locked, until := h.manager.IsLocked(account); locked {
			h.log.Info().Str("binddn", account).Time("locked_until", until).Msg("Search attempt rejected: account is locked")
			return ldap.ServerSearchResult{ResultCode: ldap.LDAPResultUnwillingToPerform},
				errors.New("account locked until " + until.UTC().Format(time.RFC3339))
		}
	}
	return h.Handler.Search(bindDN, searchReq, conn)
}
