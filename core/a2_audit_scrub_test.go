package core_test

import (
	"context"
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
)

// Security audit 2, A2-10: an erasure scrubs what is about the person and
// nothing about anybody whose address merely contains theirs.
func TestA2AuditScrubLeavesOtherPeopleAlone(t *testing.T) {
	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	for _, tc := range []struct {
		needle, logged string
		scrub          bool
	}{
		{"ann@x.test", "joann@x.test", false},
		{"ann@x.test", "jo.ann@x.test", false},
		{"brien@x.test", "o'brien@x.test", false},
		{"ann@x.test", "ann@x.test.example", false},
		{"a_b@x.test", "axb@x.test", false},
		{"%@x.test", "someone.else@x.test", false},
		{"ann@x.test", "ann@x.test", true},
		{"ann@x.test", "Ann@X.test", true},
		{"ann@x.test", "mail to 'ann@x.test' failed.", true},
		{"ann@x.test", "/invite?email=ann@x.test&org=1", true},
		{"ann@x.test", "Sent to ann@x.test.", true},
	} {
		if err := core.WriteAuditEntry(app, context.Background(), &core.AuditEntry{
			Action: "a2_probe", CollectionName: "users", RecordId: "otherperson0001",
			Meta: map[string]any{"nested": []any{map[string]any{"email": tc.logged}}},
		}, nil); err != nil {
			t.Fatal(err)
		}

		n, err := core.ScrubAuditForErasure(app, context.Background(), core.AuditScrubTarget{
			Ids: []string{"erasedperson001"}, Needles: []string{tc.needle},
		})
		if err != nil {
			t.Fatal(err)
		}
		if (n == 1) != tc.scrub {
			t.Errorf("erasing %s, entry about %q: %d scrubbed, want scrub=%v", tc.needle, tc.logged, n, tc.scrub)
		}

		// start clean
		if _, err := app.DB().NewQuery("DELETE FROM {{" + core.CollectionNameAuditLog + "}} WHERE [[action]] = 'a2_probe'").Execute(); err != nil {
			t.Fatal(err)
		}
	}
}
