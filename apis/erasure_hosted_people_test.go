package apis_test

import (
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/types"
)

// Fork-local: whole stories of people who delete their account on the hosted
// page, on a collection that does not say when an account was created.

// appleSignIn is the ordinary sign-in, as an app makes it. token is the session
// the request is made with, if any.
func (env *hostedErasureEnv) appleSignIn(t *testing.T, token string, more map[string]any) (int, map[string]any) {
	t.Helper()

	_, code := env.apple.signIn(t, "https://appleid.apple.com/auth/authorize?client_id=app.example&state=s-"+core.GenerateDefaultRandomId())
	body := map[string]any{"provider": "apple", "code": code, "codeVerifier": "v", "redirectURL": env.srv.URL + "/api/oauth2-redirect"}

	for k, v := range more {
		body[k] = v
	}

	return env.postAs(t, token, "/api/collections/users/auth-with-oauth2", body)
}

func (env *hostedErasureEnv) sendAs(t *testing.T, method, token, path string, body any) (int, map[string]any) {
	t.Helper()

	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, env.srv.URL+path, strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", token)

	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()

	out := map[string]any{}
	b, _ := io.ReadAll(res.Body)
	_ = json.Unmarshal(b, &out)

	return res.StatusCode, out
}

func (env *hostedErasureEnv) postAs(t *testing.T, token, path string, body any) (int, map[string]any) {
	t.Helper()

	return env.sendAs(t, http.MethodPost, token, path, body)
}

func (env *hostedErasureEnv) deleteAs(t *testing.T, token, path string) int {
	t.Helper()
	status, _ := env.sendAs(t, http.MethodDelete, token, path, nil)

	return status
}

// coolDownOver makes the last cancellation a day old.
func (env *hostedErasureEnv) coolDownOver(t *testing.T) {
	t.Helper()

	if _, err := env.app.NonconcurrentDB().Update(core.CollectionNameDataRequests,
		dbx.Params{"cancelledAt": types.NowDateTime().Add(-24*time.Hour - time.Second).String()}, dbx.HashExp{"recordRef": env.user.Id}).Execute(); err != nil {
		t.Fatal(err)
	}
}

func (env *hostedErasureEnv) link(t *testing.T, sub string) *core.ExternalAuth {
	t.Helper()

	l, err := env.app.FindFirstExternalAuthByExpr(dbx.HashExp{"providerId": sub})
	if err != nil {
		t.Fatalf("no link of %s: %v", sub, err)
	}

	return l
}

func (env *hostedErasureEnv) newcomer(t *testing.T, sub, email string) *core.Record {
	t.Helper()

	env.apple.sub, env.apple.email = sub, email

	if status, out := env.appleSignIn(t, "", nil); status != http.StatusOK {
		t.Fatalf("sign-up: %d %v", status, out)
	}

	u, err := env.app.FindRecordById("users", env.link(t, sub).RecordRef())
	if err != nil {
		t.Fatal(err)
	}

	return u
}

// runDue ends the waiting period and runs the job.
func (env *hostedErasureEnv) runDue(t *testing.T, u *core.Record, token string) {
	t.Helper()

	if _, err := env.app.NonconcurrentDB().Update(core.CollectionNameDataRequests,
		dbx.Params{"graceUntil": types.NowDateTime().Add(-time.Minute).String()}, dbx.HashExp{"recordRef": u.Id}).Execute(); err != nil {
		t.Fatal(err)
	}

	// env.runJobs does the rest; the account is blanked a moment before the job ends
	for range 100 {
		if s := env.status(t, token); s != "scheduled" && s != "processing" {
			return
		}

		time.Sleep(100 * time.Millisecond)
	}
}

// What App Store review does: sign up with Apple, then delete the account the
// same minute. No email ever arrives.
func TestHostedErasureOfANewPersonWithoutAnyEmail(t *testing.T) {
	t.Parallel()

	env := newHostedErasureEnv(t)
	env.policy(t, core.ErasurePolicy{WaitDays: 7})
	u := env.newcomer(t, "sub-new", "x1y2@privaterelay.example")

	c := newBrowser(t)
	ref, token := env.begin(t, u)
	env.open(t, c, ref)

	if st, code := env.prove(t, c, ref); code != "" || st["email"] != false || st["days"] != float64(7) {
		t.Fatalf("%q %v", code, st)
	}

	out, _ := env.call(t, c, "account-deletion/confirm", ref, nil)
	env.wantReturn(t, out, "pending")

	if s := env.status(t, token); s != "scheduled" {
		t.Fatalf("status %q", s)
	}

	env.runDue(t, u, token)

	if s := env.status(t, token); s != "deleted" || !env.erased(t, u) {
		t.Fatalf("status %q", s)
	}

	if r := env.apple.revocations(); len(r) != 1 || r[0] != "rt-sub-new" {
		t.Fatalf("revoked %v", r)
	}
}

// The origin of a link is written by the server at the sign-up, and by nothing else.
func TestExternalAuthOriginComesFromTheSignUpOnly(t *testing.T) {
	t.Parallel()

	env := newHostedErasureEnv(t)
	u := env.newcomer(t, "sub-new", "new@example.com")

	if got := env.link(t, "sub-new").GetString("origin"); got != "signup" {
		t.Fatalf("the sign-up link says %q", got)
	}

	// signing in again changes nothing
	env.appleSignIn(t, "", nil)

	if got := env.link(t, "sub-new").GetString("origin"); got != "signup" {
		t.Fatalf("after another sign-in: %q", got)
	}

	// disconnected and connected again it is an ordinary link
	session, _ := u.NewAuthToken()
	if status := env.deleteAs(t, session, "/api/collections/_externalAuths/records/"+env.link(t, "sub-new").Id); status != http.StatusNoContent {
		t.Fatalf("unlink: %d", status)
	}

	env.apple.email = ""

	claim := map[string]any{"createData": map[string]any{"origin": "signup"}, "origin": "signup", "isNewRecord": true}
	if status, out := env.appleSignIn(t, session, claim); status != http.StatusOK {
		t.Fatalf("link: %d %v", status, out)
	}

	l := env.link(t, "sub-new")
	if got := l.GetString("origin"); got != "" || l.RecordRef() != u.Id {
		t.Fatalf("a link made later says %q", got)
	}

	// nor does the API write it, or show it to the person
	su, err := env.app.FindFirstRecordByFilter(core.CollectionNameSuperusers, "id != ''")
	if err != nil {
		t.Fatal(err)
	}

	super, _ := su.NewAuthToken()

	if status, out := env.sendAs(t, http.MethodPatch, super, "/api/collections/_externalAuths/records/"+l.Id, map[string]any{"origin": "signup"}); status != http.StatusOK {
		t.Fatalf("update: %d %v", status, out)
	}

	if got := env.link(t, "sub-new").GetString("origin"); got != "" {
		t.Fatalf("an update wrote %q", got)
	}

	status, out := env.postAs(t, super, "/api/collections/_externalAuths/records", map[string]any{
		"collectionRef": env.user.Collection().Id, "recordRef": env.user.Id, "provider": "google", "providerId": "g-1", "origin": "signup",
	})
	if status != http.StatusOK || env.link(t, "g-1").GetString("origin") != "" {
		t.Fatalf("a create: %d %v", status, out)
	}

	if status, out = env.sendAs(t, http.MethodGet, session, "/api/collections/_externalAuths/records/"+l.Id, nil); status == http.StatusOK {
		if _, shown := out["origin"]; shown {
			t.Fatalf("the person sees it: %v", out)
		}
	} else {
		t.Fatalf("view: %d %v", status, out)
	}
}

// Somebody signs up with their own Apple Account and the address of a victim.
// When the victim comes, the squatter's link goes, and its mark with it.
func TestExternalAuthOriginOfASquatter(t *testing.T) {
	t.Parallel()

	env := newHostedErasureEnv(t)
	env.policy(t, core.ErasurePolicy{WaitDays: 7})
	env.apple.sub, env.apple.email = "sub-squatter", "squatter@example.com"

	if status, out := env.appleSignIn(t, "", map[string]any{"createData": map[string]any{"email": "victim@example.com"}}); status != http.StatusOK {
		t.Fatalf("squat: %d %v", status, out)
	}

	account := env.link(t, "sub-squatter").RecordRef()

	if got := env.link(t, "sub-squatter").GetString("origin"); got != "signup" {
		t.Fatalf("the squatter's link says %q", got)
	}

	env.apple.sub, env.apple.email = "sub-victim", "victim@example.com"

	if status, out := env.appleSignIn(t, "", nil); status != http.StatusOK {
		t.Fatalf("takeover: %d %v", status, out)
	}

	l := env.link(t, "sub-victim")
	if l.RecordRef() != account || l.GetString("origin") != "" {
		t.Fatalf("the victim's link: record %s, origin %q", l.RecordRef(), l.GetString("origin"))
	}

	if _, err := env.app.FindFirstExternalAuthByExpr(dbx.HashExp{"providerId": "sub-squatter"}); err == nil {
		t.Fatal("the squatter is still linked")
	}

	// so the squatter cannot prove a deletion of what is the victim's account now
	u, _ := env.app.FindRecordById("users", account)
	env.apple.sub, env.apple.email = "sub-squatter", "squatter@example.com"

	c := newBrowser(t)
	ref, _ := env.begin(t, u)
	env.open(t, c, ref)

	if _, code := env.prove(t, c, ref); code != "wrong_account" {
		t.Fatalf("the squatter's sign-in: %q", code)
	}
}

// An unverified account is linked anew at its next sign-in. For the same
// identity that keeps the age and the origin.
func TestExternalAuthRelinkOfTheSameIdentityKeepsItsAge(t *testing.T) {
	t.Parallel()

	for _, origin := range []string{"", "signup"} {
		t.Run("origin "+origin, func(t *testing.T) {
			env := newHostedErasureEnv(t)
			env.origin(t, origin)
			env.age(t, core.CollectionNameExternalAuths, 90*24*time.Hour)

			before := env.link(t, "sub-1")

			if _, err := env.app.NonconcurrentDB().Update("users", dbx.Params{"verified": false}, dbx.HashExp{"id": env.user.Id}).Execute(); err != nil {
				t.Fatal(err)
			}

			env.apple.email = env.user.Email()

			if status, out := env.appleSignIn(t, "", nil); status != http.StatusOK {
				t.Fatalf("%d %v", status, out)
			}

			after := env.link(t, "sub-1")
			if after.Id == before.Id {
				t.Skip("the sign-in no longer links anew")
			}

			if !after.Created().Equal(before.Created()) || after.GetString("origin") != origin {
				t.Fatalf("created %s, was %s; origin %q", after.Created(), before.Created(), after.GetString("origin"))
			}
		})
	}
}

func TestHostedErasureWithAnEmailedCode(t *testing.T) {
	t.Parallel()

	env := newHostedErasureEnv(t)
	env.policy(t, core.ErasurePolicy{WaitDays: 7})
	env.codeOnly(t)

	c := newBrowser(t)
	ref, token := env.begin(t, env.user)
	env.open(t, c, ref)

	st, _ := env.call(t, c, "account-deletion/state", ref, nil)
	if st["code"] != true || st["password"] != false || len(st["providers"].([]any)) != 0 {
		t.Fatalf("%v", st)
	}

	// no code was sent yet
	if _, code := env.call(t, c, "account-deletion/code", ref, map[string]any{"code": ""}); code != "code" {
		t.Fatalf("an empty code: %q", code)
	}

	first := env.mailedCode(t, c, ref)
	second := env.mailedCode(t, c, ref)

	if _, code := env.call(t, c, "account-deletion/code", ref, map[string]any{"code": first}); code != "code" || first == second {
		t.Fatalf("a replaced code: %q", code)
	}

	// it is good for this page only
	other, _ := env.begin(t, env.user)
	env.open(t, c, other)

	if _, code := env.call(t, c, "account-deletion/code", other, map[string]any{"code": second}); code != "code" {
		t.Fatalf("a code of another page: %q", code)
	}

	if st, code := env.call(t, c, "account-deletion/code", ref, map[string]any{"code": second}); code != "" || st["email"] != false || st["days"] != float64(7) {
		t.Fatalf("%q %v", code, st)
	}

	env.call(t, c, "account-deletion/confirm", ref, nil)

	if s := env.status(t, token); s != "scheduled" {
		t.Fatalf("status %q", s)
	}
}

func TestHostedErasureCodeCannotBeGuessed(t *testing.T) {
	t.Parallel()

	env := newHostedErasureEnv(t)
	env.codeOnly(t)

	c := newBrowser(t)
	ref, _ := env.begin(t, env.user)
	env.open(t, c, ref)
	good := env.mailedCode(t, c, ref)

	for range 5 {
		if _, code := env.call(t, c, "account-deletion/code", ref, map[string]any{"code": "00000000"}); code != "code" {
			t.Fatalf("a wrong code: %q", code)
		}
	}

	if _, code := env.call(t, c, "account-deletion/code", ref, map[string]any{"code": good}); code == "" {
		t.Fatal("the code still works after five wrong ones")
	}

	// and the page is no way to flood a mailbox
	sent, code := 1, ""
	for code == "" && sent < 50 {
		if _, code = env.call(t, c, "account-deletion/code/send", ref, nil); code == "" {
			sent++
		}
	}

	if code != "rate_limited" || sent > 5 {
		t.Fatalf("%d codes sent, then %q", sent, code)
	}
}

// codeOnly makes the account one that signs in with an emailed code.
func (env *hostedErasureEnv) codeOnly(t *testing.T) {
	t.Helper()

	col, _ := env.app.FindCollectionByNameOrId("users")
	col.OTP.Enabled = true
	col.PasswordAuth.Enabled = false
	col.OAuth2.Enabled = false

	if err := env.app.Save(col); err != nil {
		t.Fatal(err)
	}
}

var mailedCodeRe = regexp.MustCompile(`<strong>(\d{8})</strong>`)

func (env *hostedErasureEnv) mailedCode(t *testing.T, c *http.Client, ref string) string {
	t.Helper()

	if _, code := env.call(t, c, "account-deletion/code/send", ref, nil); code != "" {
		t.Fatalf("send: %q", code)
	}

	m := mailedCodeRe.FindStringSubmatch(env.app.TestMailer.LastMessage().HTML)
	if m == nil {
		t.Fatalf("no code in %s", env.app.TestMailer.LastMessage().HTML)
	}

	return m[1]
}

// After "Keep my account" the same kind of sign-in cannot lock the account
// again at once. The emailed link still works, so the owner is never shut out.
func TestHostedErasureCoolDownAfterKeeping(t *testing.T) {
	t.Parallel()

	env := newHostedErasureEnv(t)
	env.due(t)

	_, out := env.signIn(t, "password")
	if status, _, _ := env.postJSON(t, newBrowser(t), "/api/account-deletion/keep", map[string]any{"token": dueFor(out)["keepToken"]}); status != http.StatusOK {
		t.Fatalf("keep: %d", status)
	}

	again := func(prove func(c *http.Client, ref string) (map[string]any, string)) (map[string]any, string) {
		c := newBrowser(t)
		ref, token := env.begin(t, env.user)
		env.open(t, c, ref)

		st, code := prove(c, ref)
		if code != "" {
			t.Fatalf("%q", code)
		}

		return st, token
	}

	apple := func(c *http.Client, ref string) (map[string]any, string) { return env.prove(t, c, ref) }
	password := func(c *http.Client, ref string) (map[string]any, string) {
		return env.call(t, c, "account-deletion/password", ref, map[string]any{"password": keepPassword})
	}

	if st, _ := again(apple); st["email"] != true || st["coolDown"] != true {
		t.Fatalf("Apple again: %v", st)
	}

	if st, _ := again(password); st["email"] != false || st["days"] != float64(7) || st["coolDown"] != nil {
		t.Fatalf("another kind of proof: %v", st)
	}

	// without an address there is no link: the refusal says to come back
	if _, err := env.app.NonconcurrentDB().Update("users", dbx.Params{"email": ""}, dbx.HashExp{"id": env.user.Id}).Execute(); err != nil {
		t.Fatal(err)
	}

	var res map[string]any

	st, token := again(func(c *http.Client, ref string) (map[string]any, string) {
		st, code := env.prove(t, c, ref)
		res, _ = env.call(t, c, "account-deletion/confirm", ref, nil)

		return st, code
	})
	if res["result"] != "failed" || res["code"] != "kept_recently" || env.status(t, token) != "failed:kept_recently" {
		t.Fatalf("%v, then %v", st, res)
	}

	// a day later it is over
	env.coolDownOver(t)

	if st, _ := again(apple); st["email"] != false || st["days"] != float64(7) {
		t.Fatalf("a day later: %v", st)
	}
}

// An install is upgraded while its people are only days old: their first link
// is marked by the migration, a second one is not, and nobody needs an email.
func TestHostedErasureOfAPersonFromBeforeTheUpgrade(t *testing.T) {
	t.Parallel()

	env := newHostedErasureEnv(t)
	env.policy(t, core.ErasurePolicy{WaitDays: 7})
	env.age(t, core.CollectionNameExternalAuths, 48*time.Hour)

	var mig *core.Migration

	for _, m := range core.SystemMigrations.Items() {
		if m.File == "1780090800_add_external_auth_origin.go" {
			mig = m
		}
	}

	if err := env.app.RunInTransaction(mig.Down); err != nil {
		t.Fatal(err)
	}

	second := core.NewExternalAuth(env.app)
	second.SetCollectionRef(env.user.Collection().Id)
	second.SetRecordRef(env.user.Id)
	second.SetProvider("google")
	second.SetProviderId("g-1")

	if err := env.app.Save(second); err != nil {
		t.Fatal(err)
	}

	for range 2 {
		if err := env.app.RunInTransaction(mig.Up); err != nil {
			t.Fatal(err)
		}
	}

	if first, later := env.link(t, "sub-1").Origin(), env.link(t, "g-1").Origin(); first != core.ExternalAuthOriginExisting || later != "" {
		t.Fatalf("origins %q and %q", first, later)
	}

	c := newBrowser(t)
	ref, token := env.begin(t, env.user)
	env.open(t, c, ref)

	if st, code := env.prove(t, c, ref); code != "" || st["email"] != false || st["days"] != float64(7) {
		t.Fatalf("%q %v", code, st)
	}

	env.call(t, c, "account-deletion/confirm", ref, nil)

	if s := env.status(t, token); s != "scheduled" {
		t.Fatalf("status %q", s)
	}
}
