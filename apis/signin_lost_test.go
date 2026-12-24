package apis

import (
	"strconv"
	"testing"
	"time"
)

// A refused last step counts once however often it is posted, and the memory of
// them is bounded.
func TestLostSignInsCountOnceAndAreBounded(t *testing.T) {
	t.Parallel()

	l := &lostSignIns{seen: map[string]time.Time{}}
	now := time.Now()

	if !l.first(" AbC ", now) || l.first("abc", now) {
		t.Fatal("the same request counted twice")
	}

	for i := range maxLostSignIns {
		l.first(strconv.Itoa(i), now)
	}

	if l.first("one-too-many", now) || len(l.seen) > maxLostSignIns {
		t.Fatal("kept more than the limit")
	}

	if !l.first("later", now.Add(lostSignInTTL+time.Second)) {
		t.Fatal("expired entries did not make room")
	}
}
