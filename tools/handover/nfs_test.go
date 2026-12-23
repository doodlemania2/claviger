//go:build unix

package handover

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/doodlemania2/claviger/core"
)

const idC = "ca-auth--azd-1000000200-bbbb-ccccc" // same revision as idB

// nfsView is one NFS client's view of the shared volume (#64). A lookup that
// found no file is answered from the cache for ttl (the parent directory's
// cached attributes), so a file another client creates stays invisible that
// long. An open with O_CREATE always goes to the server, and an existing file
// is read fresh (close-to-open).
type nfsView struct {
	ttl time.Duration
	mu  sync.Mutex
	neg map[string]time.Time
}

func newNFSView(ttl time.Duration) *nfsView {
	return &nfsView{ttl: ttl, neg: map[string]time.Time{}}
}

func (v *nfsView) open(name string, flag int, perm os.FileMode) (*os.File, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if flag&os.O_CREATE == 0 {
		if since, ok := v.neg[name]; ok && time.Since(since) < v.ttl {
			return nil, &os.PathError{Op: "open", Path: name, Err: os.ErrNotExist}
		}
	}
	delete(v.neg, name)
	f, err := os.OpenFile(name, flag, perm)
	if os.IsNotExist(err) {
		v.neg[name] = time.Now()
	}
	return f, err
}

func nfsConfig(dir, id string, ttl time.Duration) Config {
	c := testConfig(dir, id)
	c.Timeout = 3 * time.Second
	c.openFile = newNFSView(ttl).open
	return c
}

// assertProven: r took the volume by proof, quickly, with no WARN.
func assertProven(t *testing.T, dir string, r *replica, d time.Duration) {
	t.Helper()
	select {
	case <-r.done:
	case <-time.After(d):
		t.Fatalf("%s did not take over within %s:\n%s", r.id, d, eventLog(t, dir))
	}
	if r.result != Confirmed || strings.Contains(eventLog(t, dir), "WARN") {
		t.Fatalf("result = %v:\n%s", r.result, eventLog(t, dir))
	}
	r.led.assertNoOverlap(t)
}

// T15 (prod 2026-09-28 and 2026-10-16): the outgoing replica drops the lock a
// moment before it acks. An incoming replica that looks in between finds no ack
// and must not go on believing that from its cache.
func TestAckWrittenAfterTheLockWasSeenFree(t *testing.T) {
	dir, led := t.TempDir(), newLedger()
	_ = writeState(filepath.Join(dir, LockFile), "") // not a fresh volume, lock free
	_ = writeState(filepath.Join(dir, OwnerFile), idA)

	b := startReplica(t, nfsConfig(dir, idB, time.Minute), led, 0)
	time.Sleep(300 * time.Millisecond)
	if led.isServing(idB) {
		t.Fatal("B served without an ack")
	}
	if err := writeState(filepath.Join(dir, AckFile), idB); err != nil {
		t.Fatal(err)
	}
	assertProven(t, dir, b, 900*time.Millisecond)
}

// T16 (prod 2026-10-16): the outgoing replica has looked for a request before
// and found none, so its NFS cache hides the one that comes.
func TestRequestHiddenFromTheOutgoingReplica(t *testing.T) {
	dir, led := t.TempDir(), newLedger()
	a := startReplica(t, nfsConfig(dir, idA, time.Minute), led, 0)
	a.waitServing(t, 5*time.Second)
	time.Sleep(150 * time.Millisecond)
	b := startReplica(t, nfsConfig(dir, idB, time.Minute), led, 0)
	assertProven(t, dir, b, 900*time.Millisecond)
}

// T17 (prod 2026-10-12): A released for a replica that died before serving, so
// nobody is left to ack to C.
func TestOwnerReleasedForAReplicaThatDied(t *testing.T) {
	dir, led := t.TempDir(), newLedger()
	a := startReplica(t, testConfig(dir, idA), led, 0)
	a.waitServing(t, 5*time.Second)
	if err := writeState(filepath.Join(dir, RequestFile), idB); err != nil {
		t.Fatal(err)
	}
	<-a.parked
	c := startReplica(t, testConfig(dir, idC), led, 0)
	assertProven(t, dir, c, 2*time.Second)
}

// T18 and T20: a clean stop is proof, a kill is not.
func TestOwnerStoppedCleanlyOrKilled(t *testing.T) {
	for _, clean := range []bool{true, false} {
		dir, led := t.TempDir(), newLedger()
		a := startReplica(t, testConfig(dir, idA), led, 0)
		a.waitServing(t, 5*time.Second)
		if clean {
			a.h.MarkStopped()
		}
		a.kill()

		cfg := testConfig(dir, idB)
		cfg.Timeout = time.Second
		b := startReplica(t, cfg, led, 0)
		if clean {
			assertProven(t, dir, b, 700*time.Millisecond)
			continue
		}
		<-b.done
		if b.result != FailedOpen || !strings.Contains(eventLog(t, dir), "never acknowledged within 1s") {
			t.Fatalf("killed owner: result = %v:\n%s", b.result, eventLog(t, dir))
		}

		// B failed open, so it may not vouch for the volume when it stops
		b.h.MarkStopped()
		if got := readFile(dir, OwnerFile); got != idB {
			t.Fatalf("a fail-open replica recorded a clean stop: owner = %q", got)
		}
	}
}

// T21: once a replica without the lock serves, an older clean stop proves
// nothing.
func TestSkippedHandoverForgetsTheCleanStop(t *testing.T) {
	noLock := testConfig("", idB)
	noLock.lock = func(*os.File) (bool, error) { return false, os.ErrInvalid }
	killSwitch := testConfig("", idB)
	killSwitch.Timeout = 0
	multi := testConfig("", idB)
	multi.MultiReplica = true

	for name, cfg := range map[string]Config{"no lock": noLock, "kill switch": killSwitch, "multi replica": multi} {
		t.Run(name, func(t *testing.T) {
			cfg.Dir = t.TempDir()
			_ = writeState(filepath.Join(cfg.Dir, LockFile), "")
			_ = writeState(filepath.Join(cfg.Dir, OwnerFile), stoppedPrefix+idA)
			b := startReplica(t, cfg, newLedger(), 0)
			<-b.done
			if New(testConfig(cfg.Dir, idC)).ownerIsGone() {
				t.Fatal("the next replica would start next to this one")
			}
		})
	}
}

// The terminate hook records the clean stop only after the databases closed,
// and not for a restart in place.
func TestTerminateRecordsCleanStop(t *testing.T) {
	dir := t.TempDir()
	app := newApp(t, dir)
	Attach(app, testConfig(dir, idA), Options{Park: func() { t.Error("parked") }})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}

	terminate := func(restart bool, final func()) {
		t.Helper()
		err := app.OnTerminate().Trigger(&core.TerminateEvent{App: app, IsRestart: restart}, func(*core.TerminateEvent) error {
			final()
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	stillOwner := func() {
		if got := readFile(dir, OwnerFile); got != idA {
			t.Errorf("owner = %q before the databases closed", got)
		}
		if f, err := os.OpenFile(filepath.Join(dir, LockFile), os.O_WRONLY, 0o644); err != nil {
			t.Error(err)
		} else {
			if held, err := tryLock(f); err != nil || !held {
				t.Errorf("lock dropped before the databases closed (held=%v err=%v)", held, err)
			}
			_ = f.Close()
		}
	}

	terminate(true, stillOwner)
	stillOwner()
	terminate(false, func() { stillOwner(); _ = app.ClearBootstrap() })
	if got := readFile(dir, OwnerFile); got != stoppedPrefix+idA {
		t.Fatalf("owner = %q, want the clean stop", got)
	}
}

// Two incoming replicas: the request of the one without the lock was cleared.
// It asks again, but never over somebody else's request.
func TestWaiterWithoutTheLockAsksAgain(t *testing.T) {
	dir, led := t.TempDir(), newLedger()
	_ = writeState(filepath.Join(dir, LockFile), "")
	unlock := holdLock(t, dir)
	b := startReplica(t, testConfig(dir, idB), led, 0)
	waitFor(t, 5*time.Second, "the first request", func() bool { return readFile(dir, RequestFile) == idB })

	_ = writeState(filepath.Join(dir, RequestFile), idC)
	time.Sleep(300 * time.Millisecond)
	if got := readFile(dir, RequestFile); got != idC {
		t.Fatalf("B overwrote C's request: %q", got)
	}

	clearState(filepath.Join(dir, RequestFile))
	waitFor(t, 5*time.Second, "B to ask again", func() bool { return readFile(dir, RequestFile) == idB })
	_ = writeState(filepath.Join(dir, AckFile), idB)
	unlock()
	assertProven(t, dir, b, 5*time.Second)
}

// A request that arrives while the app shuts down is not answered: the shutdown
// closes the databases, and an ack halfway through would be a second writer.
func TestNoReleaseWhileTerminating(t *testing.T) {
	dir := t.TempDir()
	app := newApp(t, dir)
	Attach(app, testConfig(dir, idA), Options{Park: func() { t.Error("parked") }})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	serve := &core.ServeEvent{App: app, Server: &http.Server{}}
	if err := app.OnServe().Trigger(serve, func(*core.ServeEvent) error { return nil }); err != nil {
		t.Fatal(err)
	}

	terminate := func(restart bool) {
		t.Helper()
		err := app.OnTerminate().Trigger(&core.TerminateEvent{App: app, IsRestart: restart}, func(*core.TerminateEvent) error {
			_ = writeState(filepath.Join(dir, RequestFile), idB) // B asks while the databases close
			time.Sleep(400 * time.Millisecond)                   // many polls
			if readFile(dir, AckFile) != "" || !app.IsBootstrapped() {
				t.Error("released during the shutdown")
			}
			if !restart {
				return app.ClearBootstrap()
			}
			clearState(filepath.Join(dir, RequestFile))
			return nil // execve failed
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	terminate(true)
	terminate(false)
	if got := readFile(dir, OwnerFile); got != stoppedPrefix+idA {
		t.Fatalf("owner = %q, want the clean stop", got)
	}
}

// After a restart in place that failed, the replica serves on and answers.
func TestReleaseAfterAFailedRestart(t *testing.T) {
	h := New(testConfig(t.TempDir(), idA))
	h.setTerminating(true)
	if h.claimRelease() {
		t.Fatal("released while terminating")
	}
	h.setTerminating(false)
	if !h.claimRelease() || !h.Released() {
		t.Fatal("no release after the failed restart")
	}
}

// The released list is trimmed in place: a rename would swap the file under a
// replica that reads it over NFS.
func TestTrimKeepsTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	_ = os.WriteFile(path, []byte("1\n2\n3\n"), 0o644)
	before, _ := os.Stat(path)
	trimFile(path, 2)
	after, err := os.Stat(path)
	if err != nil || !os.SameFile(before, after) || readTrim(path) != "2\n3" {
		t.Fatalf("replaced or not trimmed: %q %v", readTrim(path), err)
	}
}
