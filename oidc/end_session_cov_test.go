package oidc_test

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
)

// An OPTIONS request is not a logout: the gate stays out of the way and the
// browser's single sign-on session survives.
func TestEndSessionGateIgnoresOtherMethods(t *testing.T) {
	e := newEnv(t)
	a, _ := e.createClient(map[string]any{"public": true, "firstParty": true})

	b := e.browser()
	_ = e.mustExchange(a, "", b.login(a, authOpts{}))

	before := ssoRowCount(t, e)
	if before == 0 {
		t.Fatal("expected a single sign-on row")
	}

	rec := b.do(http.MethodOptions, "/oidc/end_session", nil, nil)
	if strings.Contains(rec.Body.String(), `action="/oidc/end_session"`) {
		t.Fatalf("OPTIONS must not render the confirmation page: %s", rec.Body.String())
	}

	if n := ssoRowCount(t, e); n != before {
		t.Fatalf("OPTIONS changed the sso rows: %d -> %d", before, n)
	}
}

// The confirmation page passes the logout parameters on, and drops an
// oversized one.
func TestEndSessionConfirmationCarriesParameters(t *testing.T) {
	e := newEnv(t)
	a, _ := e.createClient(map[string]any{"public": true, "firstParty": true})

	b := e.browser()
	_ = e.mustExchange(a, "", b.login(a, authOpts{}))

	q := url.Values{
		"state":                    {"st-123"},
		"post_logout_redirect_uri": {"https://app.example.net/bye"},
		"logout_hint":              {strings.Repeat("x", 2049)},
	}

	page := b.do("GET", "/oidc/end_session?"+q.Encode(), nil, nil)
	if page.Code != http.StatusOK {
		t.Fatalf("confirmation page: %d %s", page.Code, page.Body.String())
	}

	body := page.Body.String()
	if !strings.Contains(body, `name="state" value="st-123"`) ||
		!strings.Contains(body, `name="post_logout_redirect_uri" value="https://app.example.net/bye"`) {
		t.Errorf("parameters were not carried on:\n%s", body)
	}

	if strings.Contains(body, `name="logout_hint"`) {
		t.Error("an oversized parameter must be dropped")
	}

	if strings.Contains(body, `name="client_id"`) {
		t.Error("an absent parameter must not become a field")
	}
}

// When revoking the Claviger session fails, the confirmed logout reports the
// failure and does not claim success.
func TestConfirmedLogoutFailsWhenRevokeFails(t *testing.T) {
	e := newEnv(t)
	a, _ := e.createClient(map[string]any{"public": true, "firstParty": true})

	b := e.browser()
	_ = e.mustExchange(a, "", b.login(a, authOpts{}))

	tests.SkipOnPostgres(t, "injects a write failure with a SQLite trigger (no Postgres equivalent)")

	if _, err := e.app.DB().NewQuery(
		"CREATE TRIGGER cov_block_revoke BEFORE UPDATE ON {{" + core.CollectionNameSessions + "}} " +
			"BEGIN SELECT RAISE(ABORT, 'revoke blocked'); END").Execute(); err != nil {
		t.Fatal(err)
	}

	rows := ssoRowCount(t, e)

	page := b.do("GET", "/oidc/end_session", nil, nil)
	m := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(page.Body.String())
	if m == nil {
		t.Fatalf("no csrf: %s", page.Body.String())
	}

	rec := b.do("POST", "/oidc/end_session", map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
		strings.NewReader(url.Values{"csrf": {m[1]}}.Encode()))

	if rec.Code < 400 {
		t.Fatalf("a failed revoke must not look like a successful logout, got %d %s", rec.Code, rec.Body.String())
	}

	if n := ssoRowCount(t, e); n != rows {
		t.Fatalf("the sso rows must survive a failed revoke: %d -> %d", rows, n)
	}
}
