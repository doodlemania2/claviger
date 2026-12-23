package apis_test

import (
	"context"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/sso"
)

// Fork-local (Claviger #92): a verified domain whose TXT record disappears.

type recheckEnv struct {
	*ssoEnv
	domainID string
	now      time.Time
}

func newRecheckEnv(t *testing.T) *recheckEnv {
	t.Helper()

	env := newSSOEnv(t)
	_, domainID := env.setupConnection(ssoSetup{Enabled: true, JIT: true, Verified: true})
	env.app.TestMailer.Reset()

	return &recheckEnv{ssoEnv: env, domainID: domainID, now: time.Now()}
}

// days runs the daily job n times.
func (e *recheckEnv) days(n int) {
	e.t.Helper()

	for range n {
		e.now = e.now.Add(24 * time.Hour)
		if err := sso.RecheckDomains(e.app, context.Background(), e.now); err != nil {
			e.t.Fatal(err)
		}
	}
}

func (e *recheckEnv) claim() *core.Record {
	e.t.Helper()

	rec, err := e.app.FindRecordById(core.CollectionNameSSODomains, e.domainID)
	orgMust(e.t, err)

	return rec
}

func (e *recheckEnv) unpublish() { clear(e.dns) }

// breakDNS makes every lookup fail without an answer (SERVFAIL, a timeout).
func (e *recheckEnv) breakDNS() { e.t.Cleanup(sso.SetResolver(brokenDNS{})) }

type brokenDNS struct{}

func (brokenDNS) LookupTXT(_ context.Context, name string) ([]string, error) {
	return nil, &net.DNSError{Err: "server misbehaving", Name: name, IsTemporary: true}
}

// a placeholder that was not filled in
var emptyPlaceholder = regexp.MustCompile(`\{[A-Z_]+\}`)

func (e *recheckEnv) routed() bool { return sso.RouteForEmail(e.app, "x@"+ssoDomain) != nil }

func (e *recheckEnv) audited(action string) int {
	e.t.Helper()

	rows, err := e.app.FindRecordsByFilter(core.CollectionNameAuditLog, "action='"+action+"'", "", 0, 0)
	orgMust(e.t, err)

	return len(rows)
}

func TestSSODomainRecordDisappears(t *testing.T) {
	e := newRecheckEnv(t)

	e.days(3)

	if e.app.TestMailer.TotalSend() != 0 || !e.claim().GetDateTime("missingSince").IsZero() {
		t.Fatal("nothing happens while the record is there")
	}

	e.unpublish()
	e.days(1)

	if e.app.TestMailer.TotalSend() != 0 {
		t.Fatal("one bad answer sends no mail")
	}

	e.days(1)

	if e.app.TestMailer.TotalSend() == 0 {
		t.Fatal("the second check warns the administrators")
	}

	msg := e.app.TestMailer.LastMessage()
	if !strings.Contains(msg.Subject, ssoDomain) || !strings.Contains(msg.HTML, sso.VerificationValue(e.claim().GetString("token"))) || emptyPlaceholder.MatchString(msg.HTML+msg.Subject) {
		t.Fatalf("the mail names the domain and the record: %s\n%s", msg.Subject, msg.HTML)
	}

	view := e.admin(http.MethodGet, "/api/orgs/"+orgP1+"/sso/domains", "").Body.String()
	for _, want := range []string{`"missing":{`, `"lapsesAt":"`, `"status":"verified"`, `"value":"claviger-verification=`} {
		if !strings.Contains(view, want) {
			t.Fatalf("the claim shows %s: %s", want, view)
		}
	}

	e.days(28) // day 30 of the check, 29 days after the first miss

	if !e.routed() || e.claim().GetInt("warnings") < 4 {
		t.Fatalf("single sign-on works through the whole grace period, with warnings: %v", e.claim().FieldsData())
	}

	e.days(1)

	rec := e.claim()
	if e.routed() || rec.GetString("status") != "pending" || rec.GetDateTime("lapsedAt").IsZero() {
		t.Fatalf("after the grace period the claim lapses: %v", rec.FieldsData())
	}

	if e.audited("sso_domain_missing") != 1 || e.audited("sso_domain_lapsed") != 1 || e.audited("sso_domain_warned") < 4 {
		t.Fatal("every step is audited")
	}

	if !strings.Contains(e.app.TestMailer.LastMessage().Subject, "stopped") {
		t.Fatalf("the lapse is mailed: %s", e.app.TestMailer.LastMessage().Subject)
	}

	// publishing it again and verifying is all it takes
	e.publishTXT(e.domainID, ssoDomain)

	got := e.must(e.admin(http.MethodPost, "/api/orgs/"+orgP1+"/sso/domains/"+e.domainID+"/verify", ""), 200)
	if got["verified"] != true || got["lapsedAt"] != nil || !e.routed() {
		t.Fatalf("expected a verified claim: %v", got)
	}
}

func TestSSODomainRecordComesBack(t *testing.T) {
	e := newRecheckEnv(t)
	verify := func() map[string]any {
		return e.must(e.admin(http.MethodPost, "/api/orgs/"+orgP1+"/sso/domains/"+e.domainID+"/verify", ""), 200)
	}

	e.unpublish()
	e.days(20)

	if got := verify(); got["verified"] != false || got["missing"] == nil || !e.routed() {
		t.Fatalf("a manual check says the record is missing and takes nothing away: %v", got)
	}

	e.publishTXT(e.domainID, sso.ChallengeLabel+ssoDomain)

	if got := verify(); got["verified"] != true || got["missing"] != nil {
		t.Fatalf("a manual check clears it at once: %v", got)
	}

	e.unpublish()
	e.days(20)
	e.publishTXT(e.domainID, ssoDomain)
	e.days(1)

	if rec := e.claim(); !rec.GetDateTime("missingSince").IsZero() || rec.GetInt("missingChecks") != 0 || rec.GetInt("warnings") != 0 {
		t.Fatalf("the daily check clears it too: %v", rec.FieldsData())
	}

	if n := e.audited("sso_domain_restored"); n != 2 {
		t.Fatalf("expected two restored entries, got %d", n)
	}

	e.unpublish()
	e.days(20)

	if !e.routed() {
		t.Fatal("the grace period starts again")
	}
}

func TestSSODomainNeverLapsesWithoutAnswersOrWarnings(t *testing.T) {
	t.Run("a DNS failure is not an answer", func(t *testing.T) {
		e := newRecheckEnv(t)
		e.breakDNS()
		e.days(60)

		if rec := e.claim(); !e.routed() || !rec.GetDateTime("missingSince").IsZero() || e.app.TestMailer.TotalSend() != 0 {
			t.Fatalf("nothing may change: %v", rec.FieldsData())
		}
	})

	t.Run("no mail, no lapse", func(t *testing.T) {
		e := newRecheckEnv(t)
		e.app.OnMailerSend().BindFunc(func(*core.MailerEvent) error { return http.ErrServerClosed })
		e.unpublish()
		e.days(60)

		if rec := e.claim(); !e.routed() || rec.GetInt("warnings") != 0 || rec.GetDateTime("missingSince").IsZero() {
			t.Fatalf("a claim must not lapse before anybody was told: %v", rec.FieldsData())
		}
	})

	t.Run("turned off", func(t *testing.T) {
		t.Setenv(sso.DomainGraceEnv, "0")
		e := newRecheckEnv(t)
		e.unpublish()
		e.days(60)

		if !e.routed() || e.app.TestMailer.TotalSend() == 0 || emptyPlaceholder.MatchString(e.app.TestMailer.LastMessage().HTML) {
			t.Fatal("warnings go out, the claim stays")
		}
	})
}

// txtFunc is a resolver made of a function.
type txtFunc func(ctx context.Context, name string) ([]string, error)

func (f txtFunc) LookupTXT(ctx context.Context, name string) ([]string, error) { return f(ctx, name) }

func TestSSODomainMixedAnswers(t *testing.T) {
	notFound := &net.DNSError{Err: "no such host", IsNotFound: true}
	failed := &net.DNSError{Err: "server misbehaving", IsTemporary: true}

	for _, tc := range []struct {
		name        string
		apex, label error // nil: an answer
		apexTXT     bool  // the answer carries the record
		labelTXT    bool
		missing     bool
	}{
		{name: "other records at the apex, no such name below", label: notFound, missing: true},
		{name: "other records at both", missing: true},
		{name: "the apex fails, no such name below", apex: failed, label: notFound},
		{name: "no such name at the apex, the lookup below fails", apex: notFound, label: failed},
		{name: "the apex fails, the record is below", apex: failed, labelTXT: true},
		{name: "a plain error is not an answer", apex: context.DeadlineExceeded, label: notFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newRecheckEnv(t)
			value := sso.VerificationValue(e.claim().GetString("token"))

			t.Cleanup(sso.SetResolver(txtFunc(func(_ context.Context, name string) ([]string, error) {
				err, has := tc.apex, tc.apexTXT
				if name != ssoDomain {
					err, has = tc.label, tc.labelTXT
				}

				if err != nil {
					return nil, err
				}

				if has {
					return []string{"v=spf1 -all", value}, nil
				}

				return []string{"v=spf1 -all"}, nil
			})))
			e.days(1)

			if got := !e.claim().GetDateTime("missingSince").IsZero(); got != tc.missing {
				t.Fatalf("missing=%v, want %v", got, tc.missing)
			}
		})
	}
}

// Each threshold alone holds a lapse back, with everything else fulfilled.
func TestSSODomainLapseThresholds(t *testing.T) {
	t.Run("five missing checks", func(t *testing.T) {
		t.Setenv(sso.DomainGraceEnv, "7")

		e := newRecheckEnv(t)
		e.unpublish()
		e.days(2)
		e.now = e.now.Add(5 * 24 * time.Hour) // the server was down
		e.days(2)

		if rec := e.claim(); !e.routed() || rec.GetInt("missingChecks") != 4 || rec.GetInt("warnings") != 2 || e.now.Before(sso.DomainLapsesAt(rec)) {
			t.Fatalf("four checks are not enough: %v", rec.FieldsData())
		}

		e.days(1)

		if e.routed() {
			t.Fatal("the fifth is")
		}
	})

	t.Run("two warnings that were sent", func(t *testing.T) {
		e := newRecheckEnv(t)
		e.unpublish()
		e.days(2)

		broken := true
		e.app.OnMailerSend().BindFunc(func(ev *core.MailerEvent) error {
			if broken {
				return http.ErrServerClosed
			}

			return ev.Next()
		})
		e.days(50)

		if rec := e.claim(); !e.routed() || rec.GetInt("warnings") != 1 || rec.GetInt("missingChecks") < 50 {
			t.Fatalf("one warning is not enough: %v", rec.FieldsData())
		}

		broken = false
		e.days(1)

		if !e.routed() {
			t.Fatal("not on the day of the second warning")
		}

		e.days(1)

		if e.routed() {
			t.Fatal("the day after it is")
		}
	})
}

func TestSSOSlowDNSOfOneOrganizationDoesNotStallTheOthers(t *testing.T) {
	e := newRecheckEnv(t) // the claim of P1

	conn := e.must(e.as("carol", http.MethodPost, "/api/orgs/"+orgP2+"/sso/connections",
		`{"name":"P2","issuer":"`+e.idp.srv.URL+`","clientId":"c","clientSecret":"s"}`), 200)
	dom := e.must(e.as("carol", http.MethodPost, "/api/orgs/"+orgP2+"/sso/domains", `{"domain":"quick.example","connection":"`+conn["id"].(string)+`"}`), 200)
	id, _ := dom["id"].(string)
	e.publishTXT(id, "quick.example")
	e.must(e.as("carol", http.MethodPost, "/api/orgs/"+orgP2+"/sso/domains/"+id+"/verify", ""), 200)

	quick := make(chan struct{})

	var once sync.Once

	stalled := false

	t.Cleanup(sso.SetResolver(txtFunc(func(ctx context.Context, name string) ([]string, error) {
		if strings.HasSuffix(name, "quick.example") {
			once.Do(func() { close(quick) })

			return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
		}

		select { // P1's server hangs until P2 was served
		case <-quick:
		case <-ctx.Done():
			stalled = true
		case <-time.After(3 * time.Second):
			stalled = true
		}

		return nil, context.DeadlineExceeded
	})))

	e.days(1)

	if stalled {
		t.Fatal("P2 had to wait for P1's DNS server")
	}
}
