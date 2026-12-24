package sso_test

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/sso"
	"github.com/doodlemania2/claviger/tests"
)

// The lapse of a domain claim: it suspends exactly the people it should, or
// nothing at all. No t.Parallel(): the DNS resolver is process wide.

// goneDNS answers that there is no record, after calling before.
type goneDNS struct{ before func() }

func (d goneDNS) LookupTXT(context.Context, string) ([]string, error) {
	if d.before != nil {
		d.before()
	}

	return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
}

type lapsing struct {
	*covEnv

	claim               *core.Record
	inside, out, keeper *core.Record // memberships
}

// newLapsing has a claim whose record has been gone long enough to lapse at
// the next check: a single sign-on member of the domain, one from elsewhere and
// an owner added by hand.
func newLapsing(t *testing.T) *lapsing {
	t.Helper()

	env := &lapsing{covEnv: newCovEnv(t)}
	env.connectionRecord(t, nil)

	rows, err := env.app.FindAllRecords(core.CollectionNameSSODomains)
	if err != nil {
		t.Fatal(err)
	}

	env.claim = rows[0]
	env.exec(t, "UPDATE {{_ssoDomains}} SET [[missingSince]]={:since}, [[lastFoundAt]]={:since}, [[missingChecks]]=10, "+
		"[[warnings]]=3, [[warnedAt]]={:warned}", dbx.Params{"since": ago(40 * 24 * time.Hour), "warned": ago(72 * time.Hour)})

	_, env.inside = env.member(t, "in@"+covDomain, "member", "sso", nil)
	_, env.out = env.member(t, "out@example.net", "member", "sso", nil)
	_, env.keeper = env.member(t, "boss@example.net", "owner", "manual", nil)

	return env
}

func (env *lapsing) recheck(t *testing.T, dns goneDNS) error {
	t.Helper()
	t.Cleanup(sso.SetResolver(dns))

	return sso.RecheckDomains(env.app, context.Background(), time.Now())
}

func (env *lapsing) status(t *testing.T, r *core.Record) string {
	t.Helper()

	return env.reload(t, r).GetString("status")
}

func TestLapseSuspendsOnlyTheMembersOfTheDomain(t *testing.T) {
	env := newLapsing(t)

	if err := env.recheck(t, goneDNS{}); err != nil {
		t.Fatal(err)
	}

	if got := env.status(t, env.claim); got != core.SSODomainPending {
		t.Fatalf("claim %q", got)
	}

	for name, want := range map[*core.Record]string{env.inside: "suspended", env.out: "active", env.keeper: "active"} {
		if got := env.status(t, name); got != want {
			t.Errorf("member %s: %q, want %q", name.GetString("role"), got, want)
		}
	}
}

func TestLapseThatFailsHalfWayChangesNothing(t *testing.T) {
	for name, breakIt := range map[string]func(t *testing.T, env *lapsing){
		"the claim cannot lapse": func(t *testing.T, env *lapsing) {
			tests.BlockWrites(t, env.app, "no_lapse", core.CollectionNameSSODomains, "UPDATE", "status")
		},
		"a member cannot be suspended": func(t *testing.T, env *lapsing) {
			tests.BlockWrites(t, env.app, "no_suspend", core.CollectionNameOrgMembers, "UPDATE", "status")
		},
		"the lapse cannot be noted on the member": func(t *testing.T, env *lapsing) {
			tests.BlockWrites(t, env.app, "no_mark", core.CollectionNameOrgMembers, "UPDATE", "ssoLapsedDomain")
		},
		"the organization is gone": func(t *testing.T, env *lapsing) { env.exec(t, "DELETE FROM {{_orgs}}", nil) },
	} {
		t.Run(name, func(t *testing.T) {
			env := newLapsing(t)
			breakIt(t, env)

			if err := env.recheck(t, goneDNS{}); err == nil {
				t.Fatal("the failure was not reported")
			}

			if got := env.status(t, env.claim); got != core.SSODomainVerified {
				t.Errorf("claim %q", got)
			}

			if got := env.reload(t, env.inside); got.GetString("status") != "active" || got.GetString("ssoLapsedDomain") != "" {
				t.Errorf("member: %v", got.FieldsData())
			}

			if n := env.audits(t, core.AuditActionSSODomainLapsed); n != 0 {
				t.Errorf("%d lapse(s) audited", n)
			}
		})
	}
}

// Somebody else changes the claim while it is being looked up, or before it
// lapses: the check leaves it alone.
func TestLapseLeavesAClaimThatChangedMeanwhile(t *testing.T) {
	setPending := func(t *testing.T, env *lapsing) {
		env.exec(t, "UPDATE {{_ssoDomains}} SET [[status]]='pending'", nil)
	}

	t.Run("during the DNS lookup", func(t *testing.T) {
		env := newLapsing(t)

		if err := env.recheck(t, goneDNS{before: func() { setPending(t, env) }}); err != nil {
			t.Fatal(err)
		}

		if got := env.reload(t, env.claim); got.GetInt("missingChecks") != 10 {
			t.Errorf("the claim was counted: %d", got.GetInt("missingChecks"))
		}

		if got := env.status(t, env.inside); got != "active" {
			t.Errorf("member %q", got)
		}
	})

	t.Run("between the check and the lapse", func(t *testing.T) {
		env := newLapsing(t)
		env.app.OnRecordAfterUpdateSuccess(core.CollectionNameSSODomains).BindFunc(func(e *core.RecordEvent) error {
			setPending(t, env)
			return e.Next()
		})

		if err := env.recheck(t, goneDNS{}); err != nil {
			t.Fatal(err)
		}

		if got := env.status(t, env.inside); got != "active" || env.audits(t, core.AuditActionSSODomainLapsed) != 0 {
			t.Errorf("lapsed although the claim had changed: member %q", got)
		}
	})

	t.Run("the claim is deleted", func(t *testing.T) {
		env := newLapsing(t)

		err := env.recheck(t, goneDNS{before: func() { env.exec(t, "DELETE FROM {{_ssoDomains}}", nil) }})
		if err == nil || env.status(t, env.inside) != "active" {
			t.Fatalf("got %v", err)
		}
	})
}

// A warning that reaches nobody does not count towards the lapse.
func TestLapseWarningThatCannotBeSentIsNotCounted(t *testing.T) {
	env := newLapsing(t)
	env.exec(t, "UPDATE {{_ssoDomains}} SET [[warnings]]=0, [[warnedAt]]=''", nil)
	env.app.OnMailerSend().BindFunc(func(*core.MailerEvent) error { return errors.New("mail server down") })

	if err := env.recheck(t, goneDNS{}); err != nil {
		t.Fatal(err)
	}

	if got := env.reload(t, env.claim); got.GetInt("warnings") != 0 || !got.GetDateTime("warnedAt").IsZero() {
		t.Errorf("a warning was counted: %v", got.FieldsData())
	}
}

func TestRecheckDomainsReportsThatItCannotList(t *testing.T) {
	env := newCovEnv(t)
	env.hide(t, core.CollectionNameSSODomains)

	if err := sso.RecheckDomains(env.app, context.Background(), time.Now()); err == nil {
		t.Fatal("no error")
	}
}
