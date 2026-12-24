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

// age makes the account's row in a system collection older.
func (env *hostedErasureEnv) age(t *testing.T, table string, by time.Duration) {
	t.Helper()
	env.set(t, table, dbx.Params{"created": types.NowDateTime().Add(-by).String()})
}

// origin changes what the account's link says about where it came from.
func (env *hostedErasureEnv) origin(t *testing.T, origin string) {
	t.Helper()
	env.set(t, core.CollectionNameExternalAuths, dbx.Params{"origin": origin})
}

func (env *hostedErasureEnv) set(t *testing.T, table string, vals dbx.Params) {
	t.Helper()

	res, err := env.app.NonconcurrentDB().Update(table, vals, dbx.HashExp{"recordRef": env.user.Id}).Execute()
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

func TestHostedErasureLinkOrigin(t *testing.T) {
	t.Parallel()

	const day = 24 * time.Hour

	zero := 0
	atOnce := [2]any{false, float64(0)}
	wait := [2]any{false, float64(7)}
	link := [2]any{true, float64(core.ErasureDefaultGraceDays)}

	for name, c := range map[string]struct {
		origin string
		age    time.Duration
		want   [2]any
	}{
		"made the account just now":                {origin: "signup", want: atOnce},
		"made the account a week ago":              {origin: "signup", age: 7 * day, want: atOnce},
		"connected just now":                       {want: link},
		"connected 29 days ago":                    {age: 29 * day, want: link},
		"connected 31 days ago":                    {age: 31 * day, want: atOnce},
		"there at the upgrade, two days old":       {origin: "existing", age: 2 * day, want: wait},
		"there at the upgrade, two months old now": {origin: "existing", age: 60 * day, want: atOnce},
		"a mark nobody knows is no mark":           {origin: "true", want: link},
	} {
		t.Run(name, func(t *testing.T) {
			env := newHostedErasureEnv(t)
			env.policy(t, core.ErasurePolicy{GraceDays: &zero, SkipEmail: true, WaitDays: 7})
			env.apple.fresh = true
			env.origin(t, c.origin)
			env.age(t, core.CollectionNameExternalAuths, c.age)

			b := newBrowser(t)
			ref, _ := env.begin(t, env.user)
			env.open(t, b, ref)

			st, code := env.prove(t, b, ref)
			if code != "" || st["email"] != c.want[0] || st["days"] != c.want[1] {
				t.Fatalf("%q %v, want %v", code, st, c.want)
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
	env.onlyThePasskey(t)
	auth := env.passkey(t)

	c := newBrowser(t)
	ref, _ := env.begin(t, env.user)
	env.open(t, c, ref)

	// a new passkey that is all a person has waits as long as it would take to
	// count as an old one
	if st, code := env.provePasskey(t, c, ref, auth); code != "" || st["email"] != false || st["days"] != float64(30) {
		t.Fatalf("the new passkey: %q %v", code, st)
	}

	env.policy(t, core.ErasurePolicy{GraceDays: &zero, SkipEmail: true})

	c = newBrowser(t)
	ref, _ = env.begin(t, env.user)
	env.open(t, c, ref)

	if st, code := env.provePasskey(t, c, ref, auth); code != "" || st["email"] != true || st["days"] != float64(14) {
		t.Fatalf("the new passkey without waitDays: %q %v", code, st)
	}
}

// onlyThePasskey leaves the account no other way to sign in.
func (env *hostedErasureEnv) onlyThePasskey(t *testing.T) {
	t.Helper()

	env.passwordAuth(t, false)

	if _, err := env.app.NonconcurrentDB().Delete(core.CollectionNameExternalAuths, dbx.HashExp{"recordRef": env.user.Id}).Execute(); err != nil {
		t.Fatal(err)
	}
}

func (env *hostedErasureEnv) passwordAuth(t *testing.T, on bool) {
	t.Helper()

	col, _ := env.app.FindCollectionByNameOrId("users")
	col.PasswordAuth.Enabled = on
	col.OTP.Enabled = false

	if err := env.app.Save(col); err != nil {
		t.Fatal(err)
	}
}

// Someone with a stolen session can add a passkey. As long as the account has
// anything older, that passkey alone must not lock it.
func TestHostedErasureNewPasskeyNextToSomethingOlder(t *testing.T) {
	t.Parallel()

	for name, prepare := range map[string]func(env *hostedErasureEnv, t *testing.T){
		"the provider of the sign-up": func(env *hostedErasureEnv, t *testing.T) { env.passwordAuth(t, false) },
		"a provider from before the upgrade": func(env *hostedErasureEnv, t *testing.T) {
			env.passwordAuth(t, false)
			env.origin(t, "existing")
		},
		"a provider connected long ago": func(env *hostedErasureEnv, t *testing.T) {
			env.passwordAuth(t, false)
			env.origin(t, "")
			env.age(t, core.CollectionNameExternalAuths, 60*24*time.Hour)
		},
		"an organization's sign-on": func(env *hostedErasureEnv, t *testing.T) {
			env.passwordAuth(t, false)
			env.origin(t, "")
			env.age(t, core.CollectionNameExternalAuths, 60*24*time.Hour)
			env.set(t, core.CollectionNameExternalAuths, dbx.Params{"provider": "sso:connection1"})
		},
		"an older passkey": func(env *hostedErasureEnv, t *testing.T) {
			env.onlyThePasskey(t)
			env.passkey(t)
			env.age(t, core.CollectionNameWebAuthnCredentials, 60*24*time.Hour)
		},
		"a password": func(env *hostedErasureEnv, t *testing.T) {
			env.onlyThePasskey(t)
			env.passwordAuth(t, true)
		},
		"codes by email": func(env *hostedErasureEnv, t *testing.T) {
			env.onlyThePasskey(t)
			env.codeOnly(t)
		},
	} {
		t.Run(name, func(t *testing.T) {
			env := newHostedErasureEnv(t)
			env.policy(t, core.ErasurePolicy{WaitDays: 7})
			prepare(env, t)
			auth := env.passkey(t)

			c := newBrowser(t)
			ref, _ := env.begin(t, env.user)
			env.open(t, c, ref)

			if st, code := env.provePasskey(t, c, ref, auth); code != "" || st["email"] != true || st["days"] != float64(14) || st["newPasskey"] != true {
				t.Fatalf("%q %v", code, st)
			}
		})
	}

	// without an address the page asks for the older one at once
	env := newHostedErasureEnv(t)
	env.policy(t, core.ErasurePolicy{WaitDays: 7})
	auth := env.passkey(t)

	if _, err := env.app.NonconcurrentDB().Update("users", dbx.Params{"email": ""}, dbx.HashExp{"id": env.user.Id}).Execute(); err != nil {
		t.Fatal(err)
	}

	c := newBrowser(t)
	ref, _ := env.begin(t, env.user)
	env.open(t, c, ref)

	if _, code := env.provePasskey(t, c, ref, auth); code != "older_proof" {
		t.Fatalf("without an address: %q", code)
	}

	if st, code := env.prove(t, c, ref); code != "" || st["email"] != false || st["days"] != float64(7) {
		t.Fatalf("the older one: %q %v", code, st)
	}
}

func (env *hostedErasureEnv) provePasskey(t *testing.T, c *http.Client, ref string, auth *softAuthenticator) (map[string]any, string) {
	t.Helper()

	begin, _ := env.call(t, c, "account-deletion/passkey/begin", ref, nil)
	answer := auth.assertion(t, challengeFrom(t, begin), env.srv.URL, env.user.Id)
	answer["sessionToken"] = begin["sessionToken"]

	return env.call(t, c, "account-deletion/passkey/finish", ref, answer)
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
	env.origin(t, "")

	c := newBrowser(t)
	ref, _ := env.begin(t, env.user)
	env.open(t, c, ref)

	if st, code := env.prove(t, c, ref); code != "" || st["email"] != true || st["days"] != float64(14) {
		t.Fatalf("%q %v", code, st)
	}
}

// Losing the passkey must not end in a dead end: with waitDays the older
// sign-ins may start the wait, and only the wait.
func TestHostedErasureWithALostPasskey(t *testing.T) {
	t.Parallel()

	zero := 0

	for name, prove := range map[string]func(env *hostedErasureEnv, c *http.Client, ref string) (map[string]any, string){
		"Apple": func(env *hostedErasureEnv, c *http.Client, ref string) (map[string]any, string) {
			return env.prove(t, c, ref)
		},
		"password": func(env *hostedErasureEnv, c *http.Client, ref string) (map[string]any, string) {
			return env.call(t, c, "account-deletion/password", ref, map[string]any{"password": keepPassword})
		},
	} {
		t.Run(name, func(t *testing.T) {
			env := newHostedErasureEnv(t)
			env.policy(t, core.ErasurePolicy{GraceDays: &zero, SkipEmail: true, WaitDays: 7})
			env.apple.fresh = true
			env.passkey(t)
			env.age(t, core.CollectionNameWebAuthnCredentials, 60*24*time.Hour)

			c := newBrowser(t)
			ref, token := env.begin(t, env.user)
			env.open(t, c, ref)

			st, _ := env.call(t, c, "account-deletion/state", ref, nil)
			if st["passkey"] != true || st["password"] != true || len(st["providers"].([]any)) != 1 {
				t.Fatalf("%v", st)
			}

			if st, code := prove(env, c, ref); code != "" || st["email"] != false || st["days"] != float64(7) {
				t.Fatalf("%q %v", code, st)
			}

			env.call(t, c, "account-deletion/confirm", ref, nil)

			if s := env.status(t, token); s != "scheduled" {
				t.Fatalf("status %q", s)
			}
		})
	}
}
