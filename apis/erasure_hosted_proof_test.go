package apis_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/apis"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/types"
)

// Fork-local: how much a proof on the page /account/delete is worth
// (docs/specs/erasure-provider-proof.md, "Strong or not").

func (env *hostedErasureEnv) backdate(t *testing.T, table string, where dbx.HashExp, age time.Duration) {
	t.Helper()

	res, err := env.app.NonconcurrentDB().Update(table,
		dbx.Params{"created": types.NowDateTime().Add(-age).String()}, where).Execute()
	if err != nil {
		t.Fatal(err)
	}

	if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("%d rows of %s changed", n, table)
	}
}

// microsoft makes the account one that signs in with Microsoft.
func (env *hostedErasureEnv) microsoft(t *testing.T) {
	t.Helper()

	col, _ := env.app.FindCollectionByNameOrId("users")
	col.OAuth2.Providers = append(col.OAuth2.Providers, core.OAuth2ProviderConfig{
		Name: "microsoft", ClientId: "ms", ClientSecret: "s", AuthURL: env.apple.srv.URL + "/auth/authorize",
		TokenURL: env.apple.srv.URL + "/auth/token", UserInfoURL: env.apple.srv.URL + "/graph/me",
	})

	if err := env.app.Save(col); err != nil {
		t.Fatal(err)
	}

	l, err := env.app.FindFirstExternalAuthByExpr(dbx.HashExp{"recordRef": env.user.Id})
	if err != nil {
		t.Fatal(err)
	}

	l.SetProvider("microsoft")

	if err := env.app.Save(l); err != nil {
		t.Fatal(err)
	}
}

func (env *hostedErasureEnv) proveWith(t *testing.T, c *http.Client, ref, provider string) (map[string]any, string) {
	t.Helper()

	out, code := env.call(t, c, "account-deletion/provider", ref, map[string]any{"provider": provider})
	if code != "" {
		t.Fatalf("provider: %s", code)
	}

	state := env.comeBack(t, c, out["url"].(string), ref)

	return env.call(t, c, "oauth2-same-window/erasure", ref, map[string]any{"state": state})
}

func TestHostedErasureLinkAge(t *testing.T) {
	t.Parallel()

	const day = 24 * time.Hour

	for name, c := range map[string]struct {
		account, link time.Duration
		strong        bool
	}{
		"added to an old account just now": {account: 400 * day, link: 0},
		"added 29 days ago":                {account: 400 * day, link: 29 * day},
		"added 31 days ago":                {account: 400 * day, link: 31 * day, strong: true},
		"added a day after the sign-up":    {account: 2 * day, link: day},
		"made by the sign-up, just now":    {strong: true},
		"made by the sign-up, a week ago":  {account: 7 * day, link: 7*day - time.Second, strong: true},
	} {
		t.Run(name, func(t *testing.T) {
			env := newHostedErasureEnv(t)
			env.immediate(t)
			env.backdate(t, "users", dbx.HashExp{"id": env.user.Id}, c.account)
			env.backdate(t, core.CollectionNameExternalAuths, dbx.HashExp{"recordRef": env.user.Id}, c.link)

			b := newBrowser(t)
			ref, token := env.begin(t, env.user)
			env.open(t, b, ref)

			st, code := env.prove(t, b, ref)
			if code != "" || st["email"] != !c.strong {
				t.Fatalf("%q %v", code, st)
			}

			if c.strong {
				return
			}

			// the emailed link, and then never less than the usual grace period
			if st["days"] != float64(core.ErasureDefaultGraceDays) {
				t.Fatalf("state %v", st)
			}

			env.call(t, b, "account-deletion/confirm", ref, nil)

			if s := env.status(t, token); s != "confirm_email" || env.erased(t, env.user) {
				t.Fatalf("status %q", s)
			}
		})
	}
}

func TestHostedErasureAppleMustSayWhenThePersonSignedIn(t *testing.T) {
	t.Parallel()

	env := newHostedErasureEnv(t)
	env.immediate(t)
	env.apple.fresh = false

	c := newBrowser(t)
	ref, token := env.begin(t, env.user)
	env.open(t, c, ref)

	if st, code := env.prove(t, c, ref); code != "" || st["email"] != true {
		t.Fatalf("%q %v", code, st)
	}

	env.call(t, c, "account-deletion/confirm", ref, nil)

	if s := env.status(t, token); s != "confirm_email" || env.erased(t, env.user) {
		t.Fatalf("status %q", s)
	}
}

func TestHostedErasureWithMicrosoft(t *testing.T) {
	t.Parallel()

	env := newHostedErasureEnv(t)
	env.immediate(t)
	env.microsoft(t)

	c := newBrowser(t)

	prove := func() (map[string]any, string) {
		ref, _ := env.begin(t, env.user)
		env.open(t, c, ref)

		return env.proveWith(t, c, ref, "microsoft")
	}

	// a live session answered although a new sign-in was asked for
	env.apple.authTime = time.Now().Add(-time.Hour).Unix()

	if _, code := prove(); code != "stale_login" {
		t.Fatalf("an old sign-in: %q", code)
	}

	// the optional claim is not turned on
	env.apple.authTime, env.apple.fresh = 0, false

	if st, code := prove(); code != "" || st["email"] != true {
		t.Fatalf("without auth_time: %q %v", code, st)
	}

	env.apple.fresh = true

	if st, code := prove(); code != "" || st["email"] != false || st["days"] != float64(0) {
		t.Fatalf("a new sign-in: %q %v", code, st)
	}
}

func TestHostedErasureSecondFactorIsNeverStrong(t *testing.T) {
	t.Parallel()

	for name, prepare := range map[string]func(env *hostedErasureEnv, t *testing.T){
		"collection with MFA": func(env *hostedErasureEnv, t *testing.T) {
			col, _ := env.app.FindCollectionByNameOrId("users")
			col.MFA.Enabled = true

			if err := env.app.Save(col); err != nil {
				t.Fatal(err)
			}
		},
		"authenticator app": func(env *hostedErasureEnv, t *testing.T) { seedTOTP(t, env.app, env.user) },
	} {
		t.Run(name, func(t *testing.T) {
			env := newHostedErasureEnv(t)
			env.immediate(t)
			prepare(env, t)

			c := newBrowser(t)
			ref, _ := env.begin(t, env.user)
			env.open(t, c, ref)

			if st, code := env.prove(t, c, ref); code != "" || st["email"] != true {
				t.Fatalf("%q %v", code, st)
			}
		})
	}
}

func TestHostedErasureShowsTheAddressOnlyAfterTheProof(t *testing.T) {
	t.Parallel()

	env := newHostedErasureEnv(t)
	c := newBrowser(t)
	ref, _ := env.begin(t, env.user)
	env.open(t, c, ref)

	st, _ := env.call(t, c, "account-deletion/state", ref, nil)
	if st["account"] != "a***@e***.com" {
		t.Fatalf("before the proof: %v", st["account"])
	}

	if st, _ = env.prove(t, c, ref); st["account"] != "apple-person@example.com" {
		t.Fatalf("after the proof: %v", st["account"])
	}
}

func TestHostedErasureProofNeedsTheReturningBrowser(t *testing.T) {
	t.Parallel()

	env := newHostedErasureEnv(t)
	c := newBrowser(t)
	ref, _ := env.begin(t, env.user)
	env.open(t, c, ref)

	site, _ := url.Parse(env.srv.URL + "/api/oauth2-same-window/erasure")

	// a browser with every cookie but the one it started with, or the ticket of the way back
	for _, without := range []string{"claviger_oauth2b_", "claviger_oauth2t_"} {
		state := env.appleRoundTrip(t, c, ref)
		other, dropped := newBrowser(t), 0

		for _, ck := range c.Jar.Cookies(site) {
			if strings.HasPrefix(ck.Name, without) {
				dropped++

				continue
			}

			other.Jar.SetCookies(site, []*http.Cookie{{Name: ck.Name, Value: ck.Value, Path: "/"}})
		}

		if _, code := env.call(t, other, "account-deletion/state", ref, nil); code != "" || dropped == 0 {
			t.Fatalf("%s: %q, %d cookies dropped", without, code, dropped)
		}

		if _, code := env.call(t, other, "oauth2-same-window/erasure", ref, map[string]any{"state": state}); code != "provider" {
			t.Fatalf("a sign-in without %s: %q", without, code)
		}
	}
}

// The first passkey only takes a sign-in of the last minutes. A thief with a
// stolen session connects their own Apple Account, signs in with it and adds a
// passkey: that must not be worth more than the connection itself. The person's
// own sign-in must keep working next to it.
func TestHostedErasureWithANewPasskey(t *testing.T) {
	t.Parallel()

	zero := 0
	env := newHostedErasureEnv(t)
	env.policy(t, core.ErasurePolicy{GraceDays: &zero, SkipEmail: true, WaitDays: 7})
	env.backdate(t, "users", dbx.HashExp{"id": env.user.Id}, 400*24*time.Hour)
	env.backdate(t, core.CollectionNameExternalAuths, dbx.HashExp{"recordRef": env.user.Id}, 400*24*time.Hour)
	auth := env.passkey(t)

	c := newBrowser(t)
	ref, _ := env.begin(t, env.user)
	env.open(t, c, ref)

	begin, _ := env.call(t, c, "account-deletion/passkey/begin", ref, nil)
	answer := auth.assertion(t, challengeFrom(t, begin), env.srv.URL, env.user.Id)
	answer["sessionToken"] = begin["sessionToken"]

	if st, code := env.call(t, c, "account-deletion/passkey/finish", ref, answer); code != "" || st["email"] != true || st["days"] != float64(14) {
		t.Fatalf("the new passkey: %q %v", code, st)
	}

	c = newBrowser(t)
	ref, _ = env.begin(t, env.user)
	env.open(t, c, ref)

	if st, code := env.prove(t, c, ref); code != "" || st["email"] != false || st["days"] != float64(7) {
		t.Fatalf("the sign-in the account always had: %q %v", code, st)
	}

	// an old passkey is the only proof again
	env.backdate(t, core.CollectionNameWebAuthnCredentials, dbx.HashExp{"recordRef": env.user.Id}, 60*24*time.Hour)

	c = newBrowser(t)
	ref, _ = env.begin(t, env.user)
	env.open(t, c, ref)

	if st, _ := env.call(t, c, "account-deletion/state", ref, nil); st["passkey"] != true || st["password"] != false || len(st["providers"].([]any)) != 0 {
		t.Fatalf("%v", st)
	}
}

func TestHostedErasureTakesNoForms(t *testing.T) {
	t.Parallel()

	env := newHostedErasureEnv(t)
	c := newBrowser(t)
	ref, token := env.begin(t, env.user)
	env.open(t, c, ref)
	env.prove(t, c, ref)

	for _, kind := range []string{"application/x-www-form-urlencoded", "text/plain", "multipart/form-data; boundary=x"} {
		// what a form with enctype text/plain can send is valid JSON
		res, err := c.Post(env.srv.URL+"/api/account-deletion/confirm", kind, strings.NewReader(`{"request":"`+ref+`"}`))
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()

		if res.StatusCode != http.StatusGone {
			t.Fatalf("%s: %d", kind, res.StatusCode)
		}
	}

	if s := env.status(t, token); s != "waiting" || env.requests(t) != 0 {
		t.Fatalf("status %q", s)
	}
}

func TestHostedErasureConcurrentConfirmations(t *testing.T) {
	t.Parallel()

	env := newHostedErasureEnv(t)
	c := newBrowser(t)
	ref, token := env.begin(t, env.user)
	env.open(t, c, ref)
	env.prove(t, c, ref)

	const n = 8

	codes := make(chan int, n)

	for range n {
		go func() {
			res, err := c.Post(env.srv.URL+"/api/account-deletion/confirm", "application/json", strings.NewReader(`{"request":"`+ref+`"}`))
			if err != nil {
				codes <- 0

				return
			}
			_ = res.Body.Close()
			codes <- res.StatusCode
		}()
	}

	count := map[int]int{}
	for range n {
		count[<-codes]++
	}

	if count[http.StatusOK] != 1 || count[http.StatusGone] != n-1 {
		t.Fatalf("answers %v", count)
	}

	if env.requests(t) != 1 || env.app.TestMailer.TotalSend() != 1 || env.status(t, token) != "confirm_email" {
		t.Fatalf("%d requests, %d emails", env.requests(t), env.app.TestMailer.TotalSend())
	}
}

func TestHostedErasureProofExpires(t *testing.T) {
	t.Parallel()

	env := newHostedErasureEnv(t)
	env.immediate(t)

	c := newBrowser(t)
	ref, token := env.begin(t, env.user)
	env.open(t, c, ref)
	env.prove(t, c, ref)
	apis.AgeHostedErasureProof(env.app, ref, 5*time.Minute)

	if _, code := env.call(t, c, "account-deletion/confirm", ref, nil); code != "proof_expired" {
		t.Fatalf("an old proof: %q", code)
	}

	if s := env.status(t, token); s != "waiting" || env.requests(t) != 0 || env.erased(t, env.user) {
		t.Fatalf("status %q", s)
	}

	// it can be shown again
	if st, code := env.prove(t, c, ref); code != "" || st["step"] != "confirm" {
		t.Fatalf("%q %v", code, st)
	}
}

func TestHostedErasureWithoutAStrongProofWaits(t *testing.T) {
	t.Parallel()

	zero := 0
	env := newHostedErasureEnv(t)
	env.policy(t, core.ErasurePolicy{GraceDays: &zero, SkipEmail: true, WaitDays: 7})

	c := newBrowser(t)
	ref, token := env.begin(t, env.user)
	env.open(t, c, ref)

	if st, code := env.prove(t, c, ref); code != "" || st["email"] != false || st["days"] != float64(7) {
		t.Fatalf("%q %v", code, st)
	}

	out, _ := env.call(t, c, "account-deletion/confirm", ref, nil)
	env.wantReturn(t, out, "pending")

	// one email, and it is only a notice
	if s := env.status(t, token); s != "scheduled" || env.app.TestMailer.TotalSend() != 1 || env.erased(t, env.user) {
		t.Fatalf("status %q, %d emails", s, env.app.TestMailer.TotalSend())
	}

	if body := env.app.TestMailer.LastMessage().HTML; !strings.Contains(body, "/erasure/cancel?token=") || strings.Contains(body, "/erasure/confirm") {
		t.Fatalf("the notice: %s", body)
	}
}

// a thief with a stolen session connects their own Apple Account
func TestHostedErasureRecentLinkDoesNotGetTheWaitingPeriod(t *testing.T) {
	t.Parallel()

	env := newHostedErasureEnv(t)
	env.policy(t, core.ErasurePolicy{WaitDays: 1})
	env.backdate(t, "users", dbx.HashExp{"id": env.user.Id}, 400*24*time.Hour)

	c := newBrowser(t)
	ref, _ := env.begin(t, env.user)
	env.open(t, c, ref)

	if st, code := env.prove(t, c, ref); code != "" || st["email"] != true || st["days"] != float64(14) {
		t.Fatalf("%q %v", code, st)
	}
}
