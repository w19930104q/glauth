package audit

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"
)

// Config configures the asynchronous audit recorder.
type Config struct {
	Enabled    bool
	Path       string
	MaxRecords int
	QueueSize  int
}

// Recorder is the authentication-facing API. Record performs only a bounded
// in-memory enqueue; a single worker owns all file I/O and retention work.
type Recorder struct {
	enabled bool
	store   *Store
	queue   chan Event

	stop chan struct{}
	done chan struct{}
	once sync.Once

	closed      atomic.Bool
	writeErrors atomic.Uint64
	closeErr    error
	logger      *zerolog.Logger
}

// NewRecorder starts the background writer. A disabled recorder is a safe
// no-op and has no storage.
func NewRecorder(cfg Config, logger *zerolog.Logger) (*Recorder, error) {
	if logger == nil {
		nop := zerolog.Nop()
		logger = &nop
	}
	if !cfg.Enabled {
		return &Recorder{enabled: false, logger: logger}, nil
	}
	if cfg.Path == "" {
		cfg.Path = "glauth-auth-audit.jsonl"
	}
	if cfg.MaxRecords <= 0 {
		cfg.MaxRecords = DefaultMaxRecords
	}
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = DefaultQueueSize
	}

	store, err := OpenStore(cfg.Path, cfg.MaxRecords)
	if err != nil {
		return nil, err
	}

	r := &Recorder{
		enabled: true,
		store:   store,
		queue:   make(chan Event, cfg.QueueSize),
		stop:    make(chan struct{}),
		done:    make(chan struct{}),
		logger:  logger,
	}
	go r.worker()
	return r, nil
}

// Enabled reports whether persistent auditing is active.
func (r *Recorder) Enabled() bool {
	return r != nil && r.enabled
}

// Record enqueues one event. It never performs file I/O or retention rewrites
// on the authentication goroutine. The queue is bounded to provide backpressure
// if the disk is unavailable; under the required 100 binds/s load the writer
// has ample margin.
func (r *Recorder) Record(event Event) {
	if r == nil || !r.enabled {
		return
	}
	if event.Time.IsZero() {
		event.Time = time.Now()
	}
	if r.closed.Load() {
		if err := r.store.Append(event); err != nil {
			r.writeErrors.Add(1)
			r.logger.Error().Err(err).Msg("failed to append audit event during shutdown")
		}
		return
	}
	r.queue <- event
}

// Query reads the retained events. Events still in the write queue may not be
// visible until Close drains them.
func (r *Recorder) Query(filter Filter) ([]Event, error) {
	if r == nil || !r.enabled {
		return nil, ErrDisabled
	}
	return r.store.Query(filter)
}

// QueueDepth exposes the current async backlog, mainly for diagnostics/tests.
func (r *Recorder) QueueDepth() int {
	if r == nil || !r.enabled {
		return 0
	}
	return len(r.queue)
}

func (r *Recorder) WriteErrors() uint64 {
	return r.writeErrors.Load()
}

// Close drains queued events, performs final retention compaction, and closes
// the durable log.
func (r *Recorder) Close() error {
	if r == nil || !r.enabled {
		return nil
	}
	r.closed.Store(true)
	r.once.Do(func() { close(r.stop) })
	<-r.done
	return r.closeErr
}

func (r *Recorder) worker() {
	defer close(r.done)

	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case event := <-r.queue:
			r.write(event)
			r.drainQueue()
		case <-ticker.C:
			if err := r.store.Sync(); err != nil && err != ErrClosed {
				r.logger.Error().Err(err).Msg("failed to sync audit log")
			}
		case <-r.stop:
			r.drainQueue()
			r.closeErr = r.store.Close()
			if r.closeErr != nil {
				r.logger.Error().Err(r.closeErr).Msg("failed to close audit log")
			}
			return
		}
	}
}

func (r *Recorder) drainQueue() {
	for {
		select {
		case event := <-r.queue:
			r.write(event)
		default:
			return
		}
	}
}

func (r *Recorder) write(event Event) {
	if err := r.store.Append(event); err != nil {
		r.writeErrors.Add(1)
		r.logger.Error().Err(err).
			Str("account", event.Account).
			Msg("failed to write authentication audit event")
	}
}

// ErrDisabled is returned by Query when auditing was not enabled.
var ErrDisabled = errorString("audit recorder is disabled")

type errorString string

func (e errorString) Error() string { return string(e) }
