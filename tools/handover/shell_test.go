//go:build unix

package handover

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// entrypoint.sh and this package speak one protocol, so a rollout can go from
// either form to the other. These tests run the real script against the package.

// fakeServer stands in for the claviger binary the script starts.
const fakeServer = `#!/bin/sh
[ "$1" = serve ] || exit 0
trap 'rm -f "$PB_DATA_DIR/.shell_serving"; exit 0' TERM INT
: > "$PB_DATA_DIR/.shell_serving"
while :; do sleep 1 & wait $!; done
`

type shellReplica struct {
	cmd *exec.Cmd
	dir string
}

func startShellReplica(t *testing.T, dir, id string) *shellReplica {
	t.Helper()
	if _, err := exec.LookPath("flock"); err != nil {
		// macOS has no flock. CI runs these on Linux, in the shell of the image ("The binary and
		// the script hand over to each other" in test.yml), and that step counts the passes.
		if os.Getenv("CI") != "" && runtime.GOOS == "linux" {
			t.Fatal("CI must have flock: these tests would otherwise verify nothing")
		}
		t.Skip("needs flock")
	}
	bin := filepath.Join(t.TempDir(), "claviger")
	if err := os.WriteFile(bin, []byte(fakeServer), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "../../entrypoint.sh")
	cmd.Env = append(os.Environ(), "PB_DATA_DIR="+dir, "PB_BIN="+bin, "PB_INSTANCE_ID="+id,
		"PB_HANDOVER_POLL=1", "PB_HANDOVER_TIMEOUT=30", "OTEL_EXPORTER_OTLP_ENDPOINT=", "PB_ADMIN_EMAIL=",
		"CLAVIGER_HANDOVER=", "CLAVIGER_DB_URL=", "LITESTREAM_REPLICA_URL=", "PB_ENCRYPTION_KEY=")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Wait()
	})
	return &shellReplica{cmd: cmd, dir: dir}
}

func (r *shellReplica) serving() bool {
	_, err := os.Stat(filepath.Join(r.dir, ".shell_serving"))
	return err == nil
}

func TestShellHandsOverToBinary(t *testing.T) {
	dir := t.TempDir()
	a := startShellReplica(t, dir, idA)
	waitFor(t, 30*time.Second, "the shell replica to serve", a.serving)

	cfg := testConfig(dir, idB)
	cfg.Timeout = 30 * time.Second
	b := startReplica(t, cfg, newLedger(), 0)
	<-b.done
	if a.serving() {
		t.Fatal("two writers")
	}
	assertProven(t, dir, b, time.Second)
	waitFor(t, 30*time.Second, "the shell's release event", func() bool {
		return strings.Contains(eventLog(t, dir), "/pb_data released to '"+idB+"'")
	})
}

func TestBinaryHandsOverToShell(t *testing.T) {
	dir, led := t.TempDir(), newLedger()
	a := startReplica(t, testConfig(dir, idA), led, 0)
	a.waitServing(t, 5*time.Second)

	b := startShellReplica(t, dir, idB)
	waitFor(t, 60*time.Second, "the shell replica to serve", func() bool {
		if b.serving() && led.isServing(idA) {
			t.Fatal("two writers")
		}
		return b.serving()
	})
	if log := eventLog(t, dir); strings.Contains(log, "WARN") || strings.Count(log, "single writer confirmed") != 2 {
		t.Fatalf("not confirmed by proof:\n%s", log)
	}
}

func TestBinaryAcceptsTheShellsCleanStop(t *testing.T) {
	dir := t.TempDir()
	a := startShellReplica(t, dir, idA)
	waitFor(t, 30*time.Second, "the shell replica to serve", a.serving)
	_ = a.cmd.Process.Signal(syscall.SIGTERM)
	_ = a.cmd.Wait()
	if got := readFile(dir, OwnerFile); got != stoppedPrefix+idA {
		t.Fatalf("owner = %q", got)
	}
	cfg := testConfig(dir, idB)
	cfg.Timeout = 30 * time.Second
	assertProven(t, dir, startReplica(t, cfg, newLedger(), 0), 10*time.Second)
}
