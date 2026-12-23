package handover

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"
)

// The state files on a shared NFS volume (#64).
//
// A Linux NFS client answers a lookup of a file it has seen MISSING from its
// cache until the directory's cached attributes expire (acdirmin/acdirmax, 30
// to 60 seconds by default). So polling for a file another replica will create
// can miss it for up to a minute. Opening a file that exists is different:
// close-to-open consistency makes open() ask the server. Hence two rules:
//
//   - read with freshRead, which opens with O_CREATE. That always reaches the
//     server, and afterwards the file exists, so its absence is never cached.
//   - write in place and clear by truncating. An empty file means "nothing".
//
// entrypoint.sh follows the same rules (fresh_read, write_state).

// stoppedPrefix marks .pb_owner when its replica stopped cleanly, see MarkStopped.
const stoppedPrefix = "stopped:"

// freshRead returns the trimmed content of a state file as the server has it
// now, creating the file (empty) when missing.
func (h *Handover) freshRead(name string) string {
	f, err := h.cfg.openFile(h.path(name), os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return ""
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// peekRequest reads the handover request. With the kill switch on
// (Timeout 0) it creates no file.
func (h *Handover) peekRequest() string {
	if h.cfg.Timeout <= 0 {
		return readTrim(h.path(RequestFile))
	}
	return h.freshRead(RequestFile)
}

func readTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// writeState writes value+"\n" in place, in one write.
func writeState(path, value string) error {
	return os.WriteFile(path, []byte(value+"\n"), 0o644)
}

// clearState empties a state file.
func clearState(path string) {
	_ = os.WriteFile(path, nil, 0o644)
}

func (h *Handover) inReleased(id string) bool {
	for _, l := range strings.Split(h.freshRead(ReleasedFile), "\n") {
		if l == id {
			return true
		}
	}
	return false
}

// ownerIsGone reports whether the recorded owner has provably stopped writing:
// it handed the volume over (to a replica that may have died since), or it
// stopped cleanly. Both are written only after its databases are closed.
func (h *Handover) ownerIsGone() bool {
	owner := h.freshRead(OwnerFile)
	return owner != "" && (strings.HasPrefix(owner, stoppedPrefix) || h.inReleased(owner))
}

// forgetOwner is for a replica that will serve without taking the lock or
// recording itself: what .pb_owner says about an earlier one is no proof for
// the next replica anymore.
func (h *Handover) forgetOwner() {
	if o := readTrim(h.path(OwnerFile)); o != "" && o != h.cfg.InstanceID {
		clearState(h.path(OwnerFile))
	}
}

// trimFile keeps the last n lines. Best-effort: the event log and the released
// list must never be what stops a replica from starting.
func trimFile(path string, n int) {
	b, err := os.ReadFile(path)
	if err != nil || bytes.Count(b, []byte("\n")) <= n {
		return
	}
	lines := bytes.SplitAfter(b, []byte("\n"))
	if len(lines) > 0 && len(lines[len(lines)-1]) == 0 {
		lines = lines[:len(lines)-1]
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	tmp := fmt.Sprintf("%s.tmp.%d", path, os.Getpid())
	if os.WriteFile(tmp, bytes.Join(lines, nil), 0o644) != nil || os.Rename(tmp, path) != nil {
		_ = os.Remove(tmp)
	}
}
