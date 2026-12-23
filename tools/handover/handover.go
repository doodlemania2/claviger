// Package handover is the in-binary version of the single-writer handover that
// entrypoint.sh performs (#35, #54, #72).
//
// SQLite allows one writer, but a container platform may start the incoming
// replica before it stops the outgoing one. Blocking the incoming replica until
// the outgoing one is gone deadlocks the rollout (readiness gates the drain),
// so the dependency is inverted and the protocol, shared with entrypoint.sh
// file for file, is:
//
//  1. incoming writes its id to .pb_handover
//  2. the outgoing replica's watcher reads an id that is not its own (and not a
//     stale one), stops serving, releases the lock, records itself in
//     .pb_released, writes the requester's id to .pb_handover_ack and parks
//  3. incoming holds the lock AND sees its own id in the ack (or sees that the
//     recorded owner is in .pb_released or stopped cleanly), writes itself to
//     .pb_owner and starts serving
//
// Rules that must survive any edit: the wait is never a blocking lock, it
// FAILS OPEN after the timeout, and the ack, not the lock, is the proof (on NFS
// a flock release can be missed). A restarted replica listed in .pb_released
// parks instead of serving. The state files are read with freshRead and
// written in place, never removed or renamed: see state.go for why (#64).
package handover

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// File names inside the data directory; identical to entrypoint.sh.
const (
	LockFile     = ".pb_singlewriter.lock"
	RequestFile  = ".pb_handover"
	AckFile      = ".pb_handover_ack"
	OwnerFile    = ".pb_owner"
	ReleasedFile = ".pb_released"
	EventLogFile = ".pb_handover.log"
)

const (
	maxEventLogLines = 500
	maxReleasedLines = 50
)

// Environment variables, the same ones entrypoint.sh reads.
const (
	EnvEnable       = "CLAVIGER_HANDOVER" // "binary" (or 1/true) turns the in-binary handover on
	EnvTimeout      = "PB_HANDOVER_TIMEOUT"
	EnvPoll         = "PB_HANDOVER_POLL"
	EnvInstanceID   = "PB_INSTANCE_ID"
	envDBURL        = "CLAVIGER_DB_URL"
	envMultiReplica = "CLAVIGER_MULTI_REPLICA"
)

// Result is what Acquire concluded.
type Result int

const (
	// Skipped: no handover applies (disabled, multi-replica on PostgreSQL,
	// unusable data dir). Serve.
	Skipped Result = iota
	// Confirmed: lock held and the ack seen (or nothing to wait for). Serve.
	Confirmed
	// FailedOpen: the wait expired or could not be confirmed. Serve anyway.
	FailedOpen
	// Parked: this replica already handed the volume over and was restarted.
	// The caller must park, never serve.
	Parked
)

// Config configures a Handover. The zero values of Poll and Step get defaults.
type Config struct {
	Dir        string
	InstanceID string
	// Timeout bounds how long the incoming replica waits. 0 disables the whole
	// mechanism (the PB_HANDOVER_TIMEOUT=0 kill switch).
	Timeout time.Duration
	// Poll is how often the outgoing replica's watcher looks for a request.
	Poll time.Duration
	// Step is how often the incoming wait re-checks the lock and the ack.
	Step time.Duration
	// MultiReplica skips everything: several replicas on PostgreSQL overlap by
	// design (see ConfigFromEnv).
	MultiReplica bool
	// Events receives every event after it is written to the durable log.
	Events func(level, msg string)

	// test seams
	lock     func(*os.File) (held bool, err error)
	openFile func(name string, flag int, perm os.FileMode) (*os.File, error)
}

// ConfigFromEnv reads the knobs entrypoint.sh reads. Durations accept a Go
// duration ("90s") or a bare number of seconds ("60").
func ConfigFromEnv(dir string) Config {
	c := Config{
		Dir:          dir,
		InstanceID:   os.Getenv(EnvInstanceID),
		Timeout:      parseSeconds(os.Getenv(EnvTimeout), 60*time.Second),
		Poll:         parseSeconds(os.Getenv(EnvPoll), 2*time.Second),
		MultiReplica: multiReplicaOnPostgres(),
	}
	if c.InstanceID == "" {
		if h, err := os.Hostname(); err == nil && h != "" {
			c.InstanceID = h
		} else {
			c.InstanceID = "unknown"
		}
	}
	return c
}

// EnabledByEnv reports whether CLAVIGER_HANDOVER asks for the binary handover.
func EnabledByEnv() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(EnvEnable))) {
	case "binary", "1", "t", "true", "yes", "on":
		return true
	}
	return false
}

func parseSeconds(s string, def time.Duration) time.Duration {
	s = strings.TrimSpace(s)
	if s == "" {
		return def
	}
	if n, err := strconv.Atoi(s); err == nil && n >= 0 {
		return time.Duration(n) * time.Second
	}
	if d, err := time.ParseDuration(s); err == nil && d >= 0 {
		return d
	}
	return def
}

func multiReplicaOnPostgres() bool {
	u := os.Getenv(envDBURL)
	if !strings.HasPrefix(u, "postgres://") && !strings.HasPrefix(u, "postgresql://") {
		return false
	}
	switch os.Getenv(envMultiReplica) {
	case "1", "t", "T", "true", "TRUE", "True":
		return true
	}
	return false
}

// Handover is one replica's side of the protocol.
type Handover struct {
	cfg Config

	mu       sync.Mutex
	lockFile *os.File
	released bool
	// confirmed: Acquire proved this replica to be the only writer
	confirmed bool
	// terminating: the app is shutting down and closes its databases itself
	terminating bool
	buffered    []event
	sink        func(level, msg string)
}

type event struct{ level, msg string }

// New returns a Handover for cfg.
func New(cfg Config) *Handover {
	if cfg.Poll <= 0 {
		cfg.Poll = 2 * time.Second
	}
	if cfg.Step <= 0 {
		cfg.Step = time.Second
	}
	if cfg.lock == nil {
		cfg.lock = tryLock
	}
	if cfg.openFile == nil {
		cfg.openFile = os.OpenFile
	}
	return &Handover{cfg: cfg, sink: cfg.Events}
}

// InstanceID is this replica's id.
func (h *Handover) InstanceID() string { return h.cfg.InstanceID }

// Released reports whether this replica has handed the volume over.
func (h *Handover) Released() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.released
}

// SetEventSink replaces the event sink and flushes anything buffered while no
// sink was set (events raised before app.Logger() exists).
func (h *Handover) SetEventSink(f func(level, msg string)) {
	h.mu.Lock()
	h.sink = f
	pending := h.buffered
	h.buffered = nil
	h.mu.Unlock()
	if f != nil {
		for _, e := range pending {
			f(e.level, e.msg)
		}
	}
}

// DeferEvents makes events buffer until SetEventSink is called.
func (h *Handover) DeferEvents() {
	h.mu.Lock()
	h.sink = nil
	h.mu.Unlock()
}

func (h *Handover) path(name string) string { return filepath.Join(h.cfg.Dir, name) }

// event: console, the durable log, then the sink (app.Logger(), and so OTLP).
func (h *Handover) event(level, msg string) {
	fmt.Fprintf(os.Stderr, "[handover] %s\n", msg)
	line := fmt.Sprintf("%s %s %s %s\n", time.Now().UTC().Format("2006-01-02T15:04:05Z"), h.cfg.InstanceID, level, msg)
	if f, err := os.OpenFile(h.path(EventLogFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
		_, _ = f.WriteString(line)
		_ = f.Close()
		trimFile(h.path(EventLogFile), maxEventLogLines)
	}

	h.mu.Lock()
	sink := h.sink
	if sink == nil {
		h.buffered = append(h.buffered, event{level, msg})
	}
	h.mu.Unlock()
	if sink != nil {
		sink(level, msg)
	}
}

// revisionEpoch extracts the azd revision epoch from a pod name
// (ca-auth--azd-1790612504-747c78d9f4-98cd2 -> 1790612504), or 0.
func revisionEpoch(name string) int64 {
	i := strings.LastIndex(name, "--azd-")
	if i < 0 {
		return 0
	}
	n := name[i+len("--azd-"):]
	if j := strings.IndexByte(n, '-'); j >= 0 {
		n = n[:j]
	}
	v, err := strconv.ParseInt(n, 10, 64)
	if err != nil {
		return 0
	}
	return v
}

// isStaleRequester: a request from a replica that has already handed over (a
// liveness restart of a parked container), or from an OLDER azd revision, must
// never be answered, or the serving replica would hand the volume back to the
// one being retired.
func (h *Handover) isStaleRequester(id string) bool {
	if h.inReleased(id) {
		return true
	}
	mine, theirs := revisionEpoch(h.cfg.InstanceID), revisionEpoch(id)
	return mine != 0 && theirs != 0 && theirs < mine
}

// Watch is the outgoing side: it polls for a request from another, non-stale
// replica and calls onRequest once with the requester's id, then returns. The
// callback must stop serving and then call Release. While the app terminates no
// request is answered. Watch returns when ctx is done. It does nothing in multi-replica mode.
func (h *Handover) Watch(ctx context.Context, onRequest func(requester string)) {
	if h.cfg.MultiReplica {
		return
	}
	ignored := ""
	for {
		requester := h.peekRequest()
		// A request carrying our own id is this replica's container
		// restarting, not a new replica. Answering it would hand the volume to
		// ourselves and flap.
		if requester != "" && requester != h.cfg.InstanceID {
			if h.isStaleRequester(requester) {
				if requester != ignored {
					h.event("WARN", fmt.Sprintf("ignoring a handover request from '%s', a replica that is being retired. This replica keeps /pb_data.", requester))
					ignored = requester
				}
			} else if h.claimRelease() {
				h.event("INFO", fmt.Sprintf("handover requested by '%s' — releasing /pb_data.", requester))
				onRequest(requester)
				return
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(h.cfg.Poll):
		}
	}
}

// claimRelease makes the release path the one that closes the databases, unless
// a shutdown already does. Without it the watcher could find the app "not
// bootstrapped" halfway through that shutdown and ack while a pool is open.
func (h *Handover) claimRelease() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.terminating {
		return false
	}
	h.released = true
	return true
}

// setTerminating keeps the watcher from releasing while the app shuts down. It
// changes nothing for a release that has begun: see Released.
func (h *Handover) setTerminating(on bool) {
	h.mu.Lock()
	h.terminating = on
	h.mu.Unlock()
}

// MarkReleasing is called first by the release path, before the server stops,
// so the park-on-terminate handler can tell a handover from a normal shutdown.
func (h *Handover) MarkReleasing() {
	h.mu.Lock()
	h.released = true
	h.mu.Unlock()
}

// Release finishes the outgoing side AFTER the caller stopped serving and
// closed its databases: it drops the lock, records this replica in
// .pb_released BEFORE acknowledging (so a liveness restart can never serve
// again), then writes the requester's id to the ack file.
func (h *Handover) Release(requester string) {
	h.MarkReleasing()
	h.Close()

	if f, err := os.OpenFile(h.path(ReleasedFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
		_, _ = f.WriteString(h.cfg.InstanceID + "\n")
		_ = f.Close()
		trimFile(h.path(ReleasedFile), maxReleasedLines)
	}
	_ = writeState(h.path(AckFile), requester)

	h.event("INFO", fmt.Sprintf("handover: /pb_data released to '%s'. Parking until this replica is drained.", requester))
}

// MarkStopped records a clean stop: the caller closed its databases and is about
// to exit without having been asked to hand over (the platform is replacing or
// stopping this replica). The next replica then needs only the lock instead of
// waiting for an ack nobody is left to write (#64). Call it BEFORE Close.
//
// Only a confirmed single writer that is still the recorded owner may say so:
// after a fail-open start another writer could be running.
func (h *Handover) MarkStopped() {
	h.mu.Lock()
	confirmed := h.confirmed
	h.mu.Unlock()
	if confirmed && h.freshRead(OwnerFile) == h.cfg.InstanceID {
		_ = writeState(h.path(OwnerFile), stoppedPrefix+h.cfg.InstanceID)
	}
}

// Close drops the single-writer lock (closing the descriptor releases it).
func (h *Handover) Close() {
	h.mu.Lock()
	f := h.lockFile
	h.lockFile = nil
	h.mu.Unlock()
	if f != nil {
		_ = f.Close()
	}
}

// ParkForever sits still until the platform drains this replica, then exits 0.
//
// Exiting early looks like a crash and the platform restarts the container,
// which then races the incoming replica for /pb_data. Health probes fail while
// parked: readiness failing is right, and liveness failing gets the container
// restarted anyway, which is why Acquire answers Parked for a released id.
func ParkForever() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	<-ch
	os.Exit(0)
}
