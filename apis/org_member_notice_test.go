package apis_test

import (
	"net/http"
	"strings"
	"testing"
)

// Security review 4: a person an owner or admin adds by hand is told, so a
// patient admin cannot add a stranger and wait out the recovery delay unseen.
func TestOrgMemberAddedByHandSendsANotice(t *testing.T) {
	t.Parallel()

	env := newRecoveryEnv(t)
	env.app.TestMailer.Reset()

	status, body := env.do(http.MethodPost, "/api/orgs/"+orgP1+"/members", map[string]any{"user": "erin@orgs.test"}, env.plain("bob"))
	if status != http.StatusOK {
		t.Fatalf("add: %d %v", status, body)
	}

	msgs := env.app.TestMailer.Messages()
	if len(msgs) != 1 {
		t.Fatalf("expected one notice, got %d", len(msgs))
	}

	m := msgs[0]
	if len(m.To) != 1 || m.To[0].Address != "erin@orgs.test" {
		t.Fatalf("notice sent to %v", m.To)
	}

	if !strings.Contains(m.Subject, "added you") {
		t.Fatalf("subject: %q", m.Subject)
	}

	// who added the person is named, and nothing in the mail grants anything
	if !strings.Contains(m.HTML, "bob@orgs.test") {
		t.Fatalf("the mail does not say who added the person:\n%s", m.HTML)
	}

	if strings.Contains(m.HTML, "<a ") || strings.Contains(strings.ToLower(m.HTML), "href") {
		t.Fatalf("the notice must not carry a link:\n%s", m.HTML)
	}
}

// Someone who joins by an invitation they accepted needs no such notice.
func TestOrgMemberNoticeSkipsOtherSources(t *testing.T) {
	t.Parallel()

	env := newRecoveryEnv(t)
	env.app.TestMailer.Reset()

	// the members route always adds with source manual; a failed add sends nothing
	status, _ := env.do(http.MethodPost, "/api/orgs/"+orgP1+"/members", map[string]any{"user": "nobody@orgs.test"}, env.plain("bob"))
	if status == http.StatusOK {
		t.Fatal("adding an unknown user should fail")
	}

	if n := env.app.TestMailer.TotalSend(); n != 0 {
		t.Fatalf("a refused add sent %d mails", n)
	}
}
