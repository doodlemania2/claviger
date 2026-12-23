package handover

import (
	"context"
	"fmt"
	"os"
	"time"
)

func (h *Handover) requestHandover() {
	if err := writeState(h.path(RequestFile), h.cfg.InstanceID); err != nil {
		h.event("WARN", fmt.Sprintf("could not write %s; the previous replica will not be asked to leave.", h.path(RequestFile)))
	}
}

// Acquire is the incoming side. It runs before anything opens data.db and
// returns once this replica may serve, or must park. It never blocks longer
// than Timeout (nor past ctx) and never fails: every problem fails open.
func (h *Handover) Acquire(ctx context.Context) Result {
	if res, done := h.precheck(); done {
		return res
	}

	// No lock file yet means no replica ever ran the handover on this volume.
	_, statErr := os.Stat(h.path(LockFile))
	fresh := statErr != nil

	f, err := os.OpenFile(h.path(LockFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		h.forgetOwner()
		h.requestHandover()
		h.event("WARN", fmt.Sprintf("cannot create %s; skipping the lock wait.", h.path(LockFile)))
		return FailedOpen
	}
	h.mu.Lock()
	h.lockFile = f
	h.mu.Unlock()

	owner := h.freshRead(OwnerFile)
	needAck := h.announce(fresh, owner)

	w := h.wait(ctx, f, needAck)
	if w.lockErr != nil {
		h.forgetOwner()
		if !needAck {
			h.requestHandover()
		}
		h.event("WARN", fmt.Sprintf("flock not found or unusable (%v) — cannot confirm the previous replica let go.", w.lockErr))
		return FailedOpen // does not record itself as the owner, like entrypoint.sh
	}
	return h.takeOver(w, owner)
}

// precheck handles the cases that need no wait. done is false when Acquire must
// go on.
func (h *Handover) precheck() (res Result, done bool) {
	if h.cfg.MultiReplica {
		h.forgetOwner()
		h.event("INFO", "multi-replica mode on PostgreSQL: skipping the single-writer handover.")
		return Skipped, true
	}
	if h.cfg.Timeout <= 0 {
		h.forgetOwner()
		h.event("WARN", "PB_HANDOVER_TIMEOUT=0 — single-writer handover disabled. Two replicas sharing /pb_data will corrupt SQLite.")
		return Skipped, true
	}
	if err := os.MkdirAll(h.cfg.Dir, 0o755); err != nil {
		h.event("WARN", fmt.Sprintf("cannot create %s; skipping single-writer handover.", h.cfg.Dir))
		return Skipped, true
	}

	// Zombie guard: already handed /pb_data over, restarted by liveness while
	// parked. Must never serve again.
	if h.inReleased(h.cfg.InstanceID) {
		h.event("INFO", "this replica already handed /pb_data over; parking instead of serving (container restarted while parked).")
		return Parked, true
	}
	return Skipped, false
}

// announce asks the previous replica to leave when there may be one, and
// reports whether its ack is needed on top of the lock.
func (h *Handover) announce(fresh bool, owner string) (needAck bool) {
	switch {
	case fresh:
		h.event("INFO", "first start on this volume; taking the lock.")
		return false
	case owner == h.cfg.InstanceID:
		// This replica's own container restarting: the previous process is
		// gone with the container, so only the lock is needed, not an ack.
		h.event("INFO", fmt.Sprintf("restarting as the current owner; waiting for the lock (up to %s)...", h.cfg.Timeout))
		return false
	}
	clearState(h.path(AckFile))
	h.requestHandover()
	h.event("INFO", fmt.Sprintf("waiting for the previous replica (%s) to release /pb_data (up to %s)...", orUnknown(owner), h.cfg.Timeout))
	return true
}

type waitResult struct {
	locked  bool
	proven  bool // the previous replica is known to have let go
	lockErr error
	waited  time.Duration
}

// wait polls, never blocking, until this replica holds the lock and knows that
// the previous one let go, or until the timeout.
func (h *Handover) wait(ctx context.Context, f *os.File, needAck bool) (w waitResult) {
	start := time.Now()
	defer func() { w.waited = time.Since(start) }()
	unasked := 0
	for {
		if h.tryTakeLock(&w, f); w.lockErr != nil {
			return w
		}
		if w.locked && (!needAck || h.previousLetGo()) {
			w.proven = true
			return w
		}
		if !w.locked {
			unasked = h.askAgain(unasked)
		}
		if time.Since(start) >= h.cfg.Timeout {
			return w
		}
		select {
		case <-ctx.Done():
			return w
		case <-time.After(h.cfg.Step):
		}
	}
}

// tryTakeLock takes the lock into w unless w has it already.
func (h *Handover) tryTakeLock(w *waitResult, f *os.File) {
	if w.locked {
		return
	}
	held, err := h.cfg.lock(f)
	w.lockErr = err
	w.locked = err == nil && !held
}

// askAgain repeats the request of a waiter without the lock when nobody is
// asking: another incoming replica overwrote it, took over and cleared its own.
// Only into an EMPTY file, so two waiters cannot keep overwriting each other,
// and only when it is empty twice in a row, because a write in progress
// truncates it first. unasked counts the empty looks.
func (h *Handover) askAgain(unasked int) int {
	if h.freshRead(RequestFile) != "" {
		return 0
	}
	if unasked == 0 {
		return 1
	}
	_ = writeState(h.path(RequestFile), h.cfg.InstanceID)
	return 0
}

// previousLetGo: the previous owner acked to this replica, or is provably gone.
func (h *Handover) previousLetGo() bool {
	return h.freshRead(AckFile) == h.cfg.InstanceID || h.ownerIsGone()
}

// takeOver reports how the wait ended and records this replica as the owner.
func (h *Handover) takeOver(w waitResult, owner string) Result {
	timeout := int(h.cfg.Timeout / time.Second)
	result := FailedOpen
	switch {
	case w.proven:
		h.event("INFO", fmt.Sprintf("/pb_data is ours after %ds — single writer confirmed.", int(w.waited.Round(time.Second)/time.Second)))
		result = Confirmed
	case w.locked:
		// After the previous replica's pod died outright, or when it runs an
		// entrypoint from before the ack (#54).
		h.event("WARN", fmt.Sprintf("lock held, but the previous replica (%s) never acknowledged within %ds. Starting — if it was still running, two writers overlapped. See DEPLOY.md and #54.", orUnknown(owner), timeout))
	default:
		h.event("WARN", fmt.Sprintf("no handover after %ds — the lock is still held. Starting anyway WITHOUT the lock: two writers are sharing /pb_data and auxiliary.db may corrupt. See DEPLOY.md, #35 and #54.", timeout))
	}

	h.mu.Lock()
	h.confirmed = result == Confirmed
	h.mu.Unlock()

	_ = writeState(h.path(OwnerFile), h.cfg.InstanceID)
	// Clear our own request, and only ours — never a newer replica's.
	if h.freshRead(RequestFile) == h.cfg.InstanceID {
		clearState(h.path(RequestFile))
	}
	clearState(h.path(AckFile))
	return result
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}
