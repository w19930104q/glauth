package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultMaxRecords is large enough for a small deployment while keeping
	// the in-memory query ring bounded. Operators can override it in config.
	DefaultMaxRecords = 100_000
	DefaultQueueSize  = 10_000
)

var ErrClosed = errors.New("audit store is closed")

// Store is a durable JSONL audit log with a bounded newest-first retention
// ring used by Query. All file mutation happens under mu; callers normally use
// Recorder so authentication goroutines never wait on disk.
type Store struct {
	mu         sync.RWMutex
	path       string
	file       *os.File
	maxRecords int
	nextID     uint64

	ring  []Event
	head  int
	count int

	evictionsSinceCompaction int
	closed                   bool
}

// OpenStore opens or creates path and restores the newest maxRecords events.
func OpenStore(path string, maxRecords int) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		path = "glauth-auth-audit.jsonl"
	}
	if maxRecords <= 0 {
		maxRecords = DefaultMaxRecords
	}
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("create audit directory %q: %w", dir, err)
		}
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit log %q: %w", path, err)
	}

	s := &Store{
		path:       path,
		file:       f,
		maxRecords: maxRecords,
		ring:       make([]Event, maxRecords),
	}
	if err := s.loadLocked(); err != nil {
		_ = f.Close()
		return nil, err
	}

	// Restore the on-disk cap immediately after restart. The ring contains only
	// the newest retained events; compacting also removes any evicted rows that
	// an interrupted batch compaction may have left in the append file.
	if err := s.compactLocked(); err != nil {
		_ = f.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) loadLocked() error {
	if _, err := s.file.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("seek audit log: %w", err)
	}
	scanner := bufio.NewScanner(s.file)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var event Event
		if err := json.Unmarshal(line, &event); err != nil {
			// A torn final write can happen if the process is killed while a
			// line is being appended. Earlier complete records remain usable.
			continue
		}
		s.pushLocked(event)
		if event.ID > s.nextID {
			s.nextID = event.ID
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read audit log: %w", err)
	}
	if _, err := s.file.Seek(0, io.SeekEnd); err != nil {
		return fmt.Errorf("rewind audit log append position: %w", err)
	}
	return nil
}

// Append durably appends one event and updates the bounded retention ring.
func (s *Store) Append(event Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}

	if event.Time.IsZero() {
		event.Time = time.Now()
	}
	if event.ID == 0 {
		s.nextID++
		event.ID = s.nextID
	} else if event.ID > s.nextID {
		s.nextID = event.ID
	}

	data, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("encode audit event: %w", err)
	}
	data = append(data, '\n')
	if _, err := s.file.Write(data); err != nil {
		return fmt.Errorf("write audit event: %w", err)
	}

	evicted := s.pushLocked(event)
	if evicted {
		s.evictionsSinceCompaction++
		// Batch rewrites so steady-state eviction does not rewrite the whole
		// log for every event. Close performs the final exact compaction.
		batch := s.maxRecords / 10
		if batch < 1 {
			batch = 1
		}
		if s.evictionsSinceCompaction >= batch {
			return s.compactLocked()
		}
	}
	return nil
}

func (s *Store) pushLocked(event Event) bool {
	if s.count < s.maxRecords {
		s.ring[s.count] = event
		s.count++
		return false
	}
	s.ring[s.head] = event
	s.head = (s.head + 1) % s.maxRecords
	return true
}

func (s *Store) orderedLocked() []Event {
	events := make([]Event, 0, s.count)
	for i := 0; i < s.count; i++ {
		idx := (s.head + i) % s.maxRecords
		events = append(events, s.ring[idx])
	}
	return events
}

// Query returns matching events in chronological order. A positive Limit
// selects the newest matching events before returning them.
func (s *Store) Query(filter Filter) ([]Event, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	events := s.orderedLocked()
	var matched []Event
	for _, event := range events {
		if !matches(event, filter) {
			continue
		}
		matched = append(matched, event)
	}
	if filter.Limit > 0 && len(matched) > filter.Limit {
		matched = matched[len(matched)-filter.Limit:]
	}
	return matched, nil
}

func matches(event Event, filter Filter) bool {
	if filter.Account != "" {
		account := strings.ToLower(strings.TrimSpace(filter.Account))
		if !strings.EqualFold(event.Account, account) && !strings.EqualFold(event.BindDN, account) {
			return false
		}
	}
	if filter.AccountContains != "" {
		needle := strings.ToLower(filter.AccountContains)
		if !strings.Contains(strings.ToLower(event.Account), needle) &&
			!strings.Contains(strings.ToLower(event.BindDN), needle) {
			return false
		}
	}
	if filter.Source != "" && !strings.EqualFold(event.Source, strings.TrimSpace(filter.Source)) {
		return false
	}
	if !filter.Start.IsZero() && event.Time.Before(filter.Start) {
		return false
	}
	if !filter.End.IsZero() && event.Time.After(filter.End) {
		return false
	}
	if filter.Success != nil && event.Success != *filter.Success {
		return false
	}
	if filter.ReasonCategory != "" && !strings.EqualFold(event.ReasonCategory, filter.ReasonCategory) {
		return false
	}
	if filter.Backend != "" && !strings.EqualFold(event.Backend, filter.Backend) {
		return false
	}
	return true
}

// Sync flushes kernel buffers to stable storage. The async recorder calls it
// periodically; event writes have already completed a write syscall and thus
// survive a normal process restart even without an explicit sync.
func (s *Store) Sync() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.file == nil {
		return ErrClosed
	}
	return s.file.Sync()
}

// Close compacts the log to exactly the retained ring, syncs it, and closes
// the file.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	if err := s.compactLocked(); err != nil {
		return err
	}
	if err := s.file.Sync(); err != nil {
		return fmt.Errorf("sync audit log: %w", err)
	}
	if err := s.file.Close(); err != nil {
		return fmt.Errorf("close audit log: %w", err)
	}
	s.closed = true
	return nil
}

// compactLocked rewrites the append log with the current retained ring. It
// must be called with mu held.
func (s *Store) compactLocked() error {
	if s.file != nil {
		_ = s.file.Sync()
		if err := s.file.Close(); err != nil {
			return fmt.Errorf("close audit log before compaction: %w", err)
		}
	}

	events := s.orderedLocked()
	dir := filepath.Dir(s.path)
	tmp, err := os.CreateTemp(dir, ".glauth-audit-*.jsonl.tmp")
	if err != nil {
		return fmt.Errorf("create audit compaction temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }

	encoder := json.NewEncoder(tmp)
	for _, event := range events {
		if err := encoder.Encode(event); err != nil {
			_ = tmp.Close()
			cleanup()
			return fmt.Errorf("encode compacted audit event: %w", err)
		}
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("sync compacted audit log: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("close compacted audit log: %w", err)
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		cleanup()
		return fmt.Errorf("replace audit log with compacted log: %w", err)
	}
	syncDirectory(dir)

	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("reopen compacted audit log: %w", err)
	}
	s.file = f
	s.evictionsSinceCompaction = 0
	return nil
}

func syncDirectory(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}
