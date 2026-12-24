package apis_test

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/apis"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/router"
	"github.com/go-webauthn/webauthn/webauthn"
)

// Fork-local: the hosted page /account/delete, end to end over HTTP with real
// cookies and a fake Apple (docs/specs/erasure-provider-proof.md).

const hostedReturn = "app.example:/account-deleted"

type hostedErasureEnv struct {
	*sameWindowEnv
	apple *fakeApple
	user  *core.Record
}

func newHostedErasureEnv(t *testing.T) *hostedErasureEnv {
	t.Helper()

	env := &hostedErasureEnv{sameWindowEnv: newSameWindowEnv(t), apple: newFakeApple(t)}
	env.srv.URL = strings.Replace(env.srv.URL, "127.0.0.1", "localhost", 1) // a passkey needs a host name
	env.app.Settings().Meta.AppURL = env.srv.URL
	env.policy(t, core.ErasurePolicy{})

	col, _ := env.app.FindCollectionByNameOrId("users")
	productionFields(col)
	col.WebAuthn.Enabled = true
	col.OAuth2.Providers = []core.OAuth2ProviderConfig{{
		Name: "apple", ClientId: "app.example", ClientSecret: "s", TokenURL: env.apple.srv.URL + "/auth/token",
	}}

	if err := env.app.Save(col); err != nil {
		t.Fatal(err)
	}

	env.user = env.person(t, "apple-person@example.com", "sub-1")
	env.apple.sub = "sub-1"
	env.runJobs(t)

	return env
}

// runJobs stands in for the cron. The lock of the job is one for the process,
// so the job of a parallel test's app makes the one started here give up.
func (env *hostedErasureEnv) runJobs(t *testing.T) {
	t.Helper()

	stop, done := make(chan struct{}), make(chan struct{})

	go func() {
		defer close(done)

		for {
			select {
			case <-stop:
				return
			case <-time.After(200 * time.Millisecond):
				core.ProcessErasures(env.app)
			}
		}
	}()

	t.Cleanup(func() {
		close(stop)
		<-done
	})
}

// productionFields leaves the fields the app collections have in production:
// nothing there says when an account was created.
func productionFields(col *core.Collection) {
	col.RemoveIndex("__pb_users_auth__created_idx")
	col.Fields.RemoveByName("created")
	col.Fields.RemoveByName("updated")
}

// person is someone who only ever signed in with Apple.
func (env *hostedErasureEnv) person(t *testing.T, email, sub string) *core.Record {
	t.Helper()

	users, _ := env.app.FindCollectionByNameOrId("users")
	u := core.NewRecord(users)
	u.SetEmail(email)
	u.SetVerified(true)
	u.SetPassword("a-random-password-nobody-knows")

	if err := env.app.Save(u); err != nil {
		t.Fatal(err)
	}

	l := core.NewExternalAuth(env.app)
	l.SetCollectionRef(users.Id)
	l.SetRecordRef(u.Id)
	l.SetProvider("apple")
	l.SetProviderId(sub)
	l.SetRaw("origin", "signup")

	if err := env.app.Save(l); err != nil {
		t.Fatal(err)
	}

	return u
}

func (env *hostedErasureEnv) policy(t *testing.T, p core.ErasurePolicy) {
	t.Helper()

	env.app.Settings().Erasure.Collections = map[string]core.ErasurePolicy{"users": p}
	if err := env.app.Save(env.app.Settings()); err != nil {
		t.Fatal(err)
	}
}

func (env *hostedErasureEnv) immediate(t *testing.T) {
	zero := 0
	env.policy(t, core.ErasurePolicy{GraceDays: &zero, SkipEmail: true})
	env.apple.fresh = true
}

func (env *hostedErasureEnv) begin(t *testing.T, u *core.Record) (ref, statusToken string) {
	t.Helper()

	req, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/", nil)
	e := &core.RequestEvent{App: env.app, Event: router.Event{Request: req}}

	out, err := apis.StartHostedErasure(e, apis.HostedErasureStart{Subject: u, Client: "client-1", ReturnURL: hostedReturn, State: "s 1"})
	if err != nil {
		t.Fatal(err)
	}

	link, _ := url.Parse(out.URL)
	if link.Path != "/account/delete" || strings.Contains(out.URL, out.StatusToken) {
		t.Fatalf("url %q", out.URL)
	}

	return link.Query().Get("request"), out.StatusToken
}

func (env *hostedErasureEnv) open(t *testing.T, c *http.Client, ref string) string {
	t.Helper()

	res, err := c.Get(env.srv.URL + "/account/delete?request=" + ref)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()

	b, _ := io.ReadAll(res.Body)
	strictPage(t, res, string(b))

	return string(b)
}

// call posts what the page's script posts and returns the status and the body;
// a failure is returned as its code.
func (env *hostedErasureEnv) call(t *testing.T, c *http.Client, path, ref string, more map[string]any) (map[string]any, string) {
	t.Helper()

	body := map[string]any{"request": ref}
	for k, v := range more {
		body[k] = v
	}

	status, out, _ := env.postJSON(t, c, "/api/"+path, body)
	if status == http.StatusOK {
		return out, ""
	}

	data, _ := out["data"].(map[string]any)
	code, _ := data["code"].(string)

	return out, code
}

// appleRoundTrip signs in at the fake Apple and comes back with the state.
func (env *hostedErasureEnv) appleRoundTrip(t *testing.T, c *http.Client, ref string) string {
	t.Helper()

	out, code := env.call(t, c, "account-deletion/provider", ref, map[string]any{"provider": "apple"})
	if code != "" {
		t.Fatalf("provider: %s", code)
	}

	return env.comeBack(t, c, out["url"].(string), ref)
}

func (env *hostedErasureEnv) comeBack(t *testing.T, c *http.Client, authURL, ref string) string {
	t.Helper()

	state, appleCode := env.apple.signIn(t, authURL)

	res, err := c.PostForm(env.srv.URL+"/api/oauth2-redirect", url.Values{"state": {state}, "code": {appleCode}})
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()

	if want := "/account/delete?request=" + ref + "#oauth2=" + state; res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != want {
		t.Fatalf("the way back is %d %q, want %q", res.StatusCode, res.Header.Get("Location"), want)
	}

	return state
}

func (env *hostedErasureEnv) prove(t *testing.T, c *http.Client, ref string) (map[string]any, string) {
	t.Helper()

	state := env.appleRoundTrip(t, c, ref)

	return env.call(t, c, "oauth2-same-window/erasure", ref, map[string]any{"state": state})
}

func (env *hostedErasureEnv) status(t *testing.T, token string) string {
	t.Helper()

	code, out, _ := env.postJSON(t, newBrowser(t), "/api/account-deletion/status", map[string]any{"statusToken": token})
	if code != http.StatusOK {
		return http.StatusText(code)
	}

	s, _ := out["status"].(string)
	if c, _ := out["code"].(string); c != "" {
		s += ":" + c
	}

	return s
}

func (env *hostedErasureEnv) requests(t *testing.T) int64 {
	t.Helper()

	n, err := env.app.CountRecords(core.CollectionNameDataRequests, dbx.HashExp{"type": "erase"})
	if err != nil {
		t.Fatal(err)
	}

	return n
}

func (env *hostedErasureEnv) erased(t *testing.T, u *core.Record) bool {
	t.Helper()

	r, err := env.app.FindRecordById("users", u.Id)
	if err != nil {
		t.Fatal(err)
	}

	return core.IsErasedAccount(r)
}

func (env *hostedErasureEnv) wantReturn(t *testing.T, out map[string]any, result string) {
	t.Helper()

	u, _ := url.Parse(out["url"].(string))
	if u.Scheme != "app.example" || u.Path != "/account-deleted" || u.Query().Get("result") != result || u.Query().Get("state") != "s 1" {
		t.Fatalf("return address %v, want the result %s", out["url"], result)
	}

	if len(u.Query()) != 2 {
		t.Fatalf("the return address says too much: %v", out["url"])
	}
}

func TestHostedErasureWithAppleDeletesAndRevokes(t *testing.T) {
	t.Parallel()

	env := newHostedErasureEnv(t)
	env.immediate(t)

	c := newBrowser(t)
	ref, token := env.begin(t, env.user)

	if html := env.open(t, c, ref); strings.Contains(html, "apple-person@example.com") {
		t.Fatal("the page shell names the account")
	}

	st, _ := env.call(t, c, "account-deletion/state", ref, nil)
	if st["step"] != "prove" || st["passkey"] != false || len(st["providers"].([]any)) != 1 || st["account"] != "a***@e***.com" {
		t.Fatalf("state %v", st)
	}

	st, code := env.prove(t, c, ref)
	if code != "" || st["step"] != "confirm" || st["email"] != false || st["days"] != float64(0) || len(st["disconnect"].([]any)) != 0 {
		t.Fatalf("after the proof: %q %v", code, st)
	}

	// a proof alone changes nothing
	if s := env.status(t, token); s != "waiting" || env.requests(t) != 0 {
		t.Fatalf("status %q with %d requests before the button", s, env.requests(t))
	}

	out, code := env.call(t, c, "account-deletion/confirm", ref, nil)
	if code != "" || out["result"] != "deleted" {
		t.Fatalf("confirm: %q %v", code, out)
	}

	env.wantReturn(t, out, "deleted")

	if !env.erased(t, env.user) || env.status(t, token) != "deleted" {
		t.Fatalf("not erased, status %q", env.status(t, token))
	}

	if r := env.apple.revocations(); len(r) != 1 || r[0] != "rt-sub-1" {
		t.Fatalf("revoked %v", r)
	}

	// it is over: the page is spent
	if _, code := env.call(t, c, "account-deletion/confirm", ref, nil); code != "gone" {
		t.Fatalf("a second confirmation: %q", code)
	}
}

func TestHostedErasureKeepsTheEmailAndTheGraceByDefault(t *testing.T) {
	t.Parallel()

	env := newHostedErasureEnv(t)
	c := newBrowser(t)
	ref, token := env.begin(t, env.user)
	env.open(t, c, ref)

	st, _ := env.prove(t, c, ref)
	if st["email"] != true || st["days"] != float64(14) {
		t.Fatalf("state %v", st)
	}

	out, _ := env.call(t, c, "account-deletion/confirm", ref, nil)
	env.wantReturn(t, out, "pending")

	if s := env.status(t, token); s != "confirm_email" || env.app.TestMailer.TotalSend() != 1 || env.erased(t, env.user) {
		t.Fatalf("status %q, %d emails", s, env.app.TestMailer.TotalSend())
	}
}

func TestHostedErasureCancelChangesNothing(t *testing.T) {
	t.Parallel()

	env := newHostedErasureEnv(t)
	env.immediate(t)

	c := newBrowser(t)
	ref, token := env.begin(t, env.user)
	env.open(t, c, ref)
	env.prove(t, c, ref)

	out, _ := env.call(t, c, "account-deletion/cancel", ref, nil)
	env.wantReturn(t, out, "cancelled")

	if s := env.status(t, token); s != "cancelled" || env.requests(t) != 0 || len(env.apple.revocations()) != 0 {
		t.Fatalf("status %q, %d requests, revoked %v", s, env.requests(t), env.apple.revocations())
	}

	if _, code := env.call(t, c, "account-deletion/confirm", ref, nil); code != "gone" {
		t.Fatalf("confirm after a cancel: %q", code)
	}
}

func TestHostedErasureNeedsAProof(t *testing.T) {
	t.Parallel()

	env := newHostedErasureEnv(t)
	env.immediate(t)

	c := newBrowser(t)
	ref, token := env.begin(t, env.user)
	env.open(t, c, ref)

	if _, code := env.call(t, c, "account-deletion/confirm", ref, nil); code != "proof_expired" {
		t.Fatalf("confirm without a proof: %q", code)
	}

	if s := env.status(t, token); s != "waiting" || env.requests(t) != 0 {
		t.Fatalf("status %q", s)
	}
}

func TestHostedErasureRefusesAnotherIdentity(t *testing.T) {
	t.Parallel()

	for name, prepare := range map[string]func(env *hostedErasureEnv, t *testing.T){
		"linked to someone else": func(env *hostedErasureEnv, t *testing.T) {
			env.person(t, "other@example.com", "sub-2")
			env.apple.sub = "sub-2"
		},
		"linked to nobody": func(env *hostedErasureEnv, _ *testing.T) { env.apple.sub = "sub-3" },
	} {
		t.Run(name, func(t *testing.T) {
			env := newHostedErasureEnv(t)
			env.immediate(t)
			prepare(env, t)

			links, _ := env.app.CountRecords(core.CollectionNameExternalAuths)
			c := newBrowser(t)
			ref, _ := env.begin(t, env.user)
			env.open(t, c, ref)

			if _, code := env.prove(t, c, ref); code != "wrong_account" {
				t.Fatalf("got %q", code)
			}

			if _, code := env.call(t, c, "account-deletion/confirm", ref, nil); code != "proof_expired" {
				t.Fatalf("confirm: %q", code)
			}

			if n, _ := env.app.CountRecords(core.CollectionNameExternalAuths); n != links {
				t.Fatal("the attempt linked an identity")
			}
		})
	}
}

func TestHostedErasureChecksTheNonceAndTheLoginTime(t *testing.T) {
	t.Parallel()

	env := newHostedErasureEnv(t)
	env.immediate(t)

	c := newBrowser(t)
	ref, _ := env.begin(t, env.user)
	env.open(t, c, ref)

	env.apple.nonce = "of-another-sign-in"
	if _, code := env.prove(t, c, ref); code != "provider" {
		t.Fatalf("a foreign nonce: %q", code)
	}

	// an old login still proves the person, but not without the email
	env.apple.nonce = ""
	env.apple.authTime = time.Now().Add(-time.Hour).Unix()

	if st, code := env.prove(t, c, ref); code != "" || st["email"] != true {
		t.Fatalf("an old login: %q %v", code, st)
	}
}

func TestHostedErasureAndTheSignInCannotBeSwapped(t *testing.T) {
	t.Parallel()

	env := newHostedErasureEnv(t)
	c := newBrowser(t)
	ref, _ := env.begin(t, env.user)
	env.open(t, c, ref)

	// an ordinary sign-in is no proof
	state := env.start(t, c, "")
	if res, err := c.PostForm(env.srv.URL+"/api/oauth2-redirect", url.Values{"state": {state}, "code": {"x"}}); err != nil {
		t.Fatal(err)
	} else {
		_ = res.Body.Close()
	}

	if _, code := env.call(t, c, "oauth2-same-window/erasure", ref, map[string]any{"state": state}); code != "provider" {
		t.Fatalf("a sign-in as a proof: %q", code)
	}

	// a proof is no sign-in, and its code never reaches the page
	state = env.appleRoundTrip(t, c, ref)
	if status, out, _ := env.postJSON(t, c, "/api/oauth2-same-window/finish", map[string]any{"state": state}); status != http.StatusBadRequest || out["code"] != nil {
		t.Fatalf("a proof as a sign-in: %d %v", status, out)
	}

	// the proof of one deletion is not one for another
	other, _ := env.begin(t, env.user)
	env.open(t, c, other)

	state = env.appleRoundTrip(t, c, ref)
	if _, code := env.call(t, c, "oauth2-same-window/erasure", other, map[string]any{"state": state}); code != "provider" {
		t.Fatalf("a proof for another deletion: %q", code)
	}
}

func TestHostedErasureBelongsToOneBrowser(t *testing.T) {
	t.Parallel()

	env := newHostedErasureEnv(t)
	victim, attacker := newBrowser(t), newBrowser(t)
	ref, _ := env.begin(t, env.user)

	env.open(t, victim, ref)
	env.open(t, attacker, ref)

	if _, code := env.call(t, attacker, "account-deletion/state", ref, nil); code != "other_browser" {
		t.Fatalf("a second browser: %q", code)
	}

	// nor with a made-up cookie
	site, _ := url.Parse(env.srv.URL)
	for _, ck := range victim.Jar.Cookies(site) {
		attacker.Jar.SetCookies(site, []*http.Cookie{{Name: ck.Name, Value: "made-up", Path: "/"}})
	}

	if len(attacker.Jar.Cookies(site)) == 0 {
		t.Fatal("the first browser has no cookie to imitate")
	}

	if _, code := env.call(t, attacker, "account-deletion/state", ref, nil); code != "other_browser" {
		t.Fatalf("a made-up cookie: %q", code)
	}

	// neither can it use a sign-in the first browser made
	state := env.appleRoundTrip(t, victim, ref)
	if _, code := env.call(t, attacker, "oauth2-same-window/erasure", ref, map[string]any{"state": state}); code != "other_browser" {
		t.Fatalf("got %q", code)
	}

	// not from another site, and not as a form
	req, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/api/account-deletion/state", strings.NewReader(`{"request":"`+ref+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "cross-site")

	res, err := victim.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()

	if res.StatusCode != http.StatusGone {
		t.Fatalf("a cross-site call: %d", res.StatusCode)
	}

	if s := env.status(t, "not-a-token-not-a-token"); s != "Not Found" {
		t.Fatalf("an unknown status token: %q", s)
	}
}

func TestHostedErasureWithThePasswordAlwaysSendsTheEmail(t *testing.T) {
	t.Parallel()

	env := newHostedErasureEnv(t)
	env.immediate(t)

	c := newBrowser(t)
	ref, _ := env.begin(t, env.user)
	env.open(t, c, ref)

	if _, code := env.call(t, c, "account-deletion/password", ref, map[string]any{"password": "wrong"}); code != "password" {
		t.Fatalf("got %q", code)
	}

	st, code := env.call(t, c, "account-deletion/password", ref, map[string]any{"password": "a-random-password-nobody-knows"})
	if code != "" || st["email"] != true || len(st["disconnect"].([]any)) != 1 {
		t.Fatalf("%q %v", code, st)
	}
}

// passkey adds a passkey to the account.
func (env *hostedErasureEnv) passkey(t *testing.T) *softAuthenticator {
	t.Helper()

	auth := newSoftAuthenticator(t, "localhost")
	wc := core.NewWebAuthnCredential(env.app)
	wc.SetCollectionRef(env.user.Collection().Id)
	wc.SetRecordRef(env.user.Id)
	wc.SetCredentialId(base64.RawURLEncoding.EncodeToString(auth.credID))
	wc.SetPublicKey(base64.RawURLEncoding.EncodeToString(auth.coseKey(t)))
	wc.SetFlags(webauthn.CredentialFlags{UserPresent: true, UserVerified: true, BackupEligible: true, BackupState: true})

	if err := env.app.Save(wc); err != nil {
		t.Fatal(err)
	}

	return auth
}

func TestHostedErasureOfAnAccountWithAPasskey(t *testing.T) {
	t.Parallel()

	env := newHostedErasureEnv(t)
	env.immediate(t)

	auth := env.passkey(t)
	env.age(t, core.CollectionNameWebAuthnCredentials, 60*24*time.Hour)

	c := newBrowser(t)
	ref, _ := env.begin(t, env.user)
	env.open(t, c, ref)

	st, _ := env.call(t, c, "account-deletion/state", ref, nil)
	if st["passkey"] != true || st["password"] != false || len(st["providers"].([]any)) != 0 {
		t.Fatalf("state %v", st)
	}

	// neither Apple nor the password replaces the passkey
	if _, code := env.call(t, c, "account-deletion/provider", ref, map[string]any{"provider": "apple"}); code != "provider" {
		t.Fatalf("apple: %q", code)
	}

	if _, code := env.call(t, c, "account-deletion/password", ref, map[string]any{"password": "a-random-password-nobody-knows"}); code != "password" {
		t.Fatalf("password: %q", code)
	}

	begin, code := env.call(t, c, "account-deletion/passkey/begin", ref, nil)
	if code != "" {
		t.Fatalf("passkey begin: %q", code)
	}

	answer := auth.assertion(t, challengeFrom(t, begin), env.srv.URL, env.user.Id)
	answer["sessionToken"] = begin["sessionToken"]

	st, code = env.call(t, c, "account-deletion/passkey/finish", ref, answer)
	if code != "" || st["step"] != "confirm" || st["email"] != false || len(st["disconnect"].([]any)) != 1 {
		t.Fatalf("after the passkey: %q %v", code, st)
	}

	// used once
	if _, code := env.call(t, c, "account-deletion/passkey/finish", ref, answer); code != "passkey" {
		t.Fatalf("a replayed assertion: %q", code)
	}

	// Apple once more, only to disconnect it
	if st, code = env.prove(t, c, ref); code != "" || len(st["disconnect"].([]any)) != 0 || st["email"] != false {
		t.Fatalf("after Apple: %q %v", code, st)
	}

	if out, _ := env.call(t, c, "account-deletion/confirm", ref, nil); out["result"] != "deleted" || len(env.apple.revocations()) != 1 {
		t.Fatalf("%v, revoked %v", out, env.apple.revocations())
	}
}

func TestHostedErasureStartedWithARecordToken(t *testing.T) {
	t.Parallel()

	env := newHostedErasureEnv(t)
	token, _ := env.user.NewAuthToken()

	req, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/api/me/erasure/hosted", nil)

	res, err := http.DefaultClient.Do(req)
	if err != nil || res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("without a token: %v %v", res, err)
	}
	_ = res.Body.Close()

	req.Header.Set("Authorization", token)

	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()

	b, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK || !strings.Contains(string(b), "/account/delete?request=") || !strings.Contains(string(b), "statusToken") {
		t.Fatalf("%d %s", res.StatusCode, b)
	}
}

func TestHostedErasureStartsAreLimited(t *testing.T) {
	t.Parallel()

	env := newHostedErasureEnv(t)
	for range 20 {
		env.begin(t, env.user)
	}

	req, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/", nil)
	e := &core.RequestEvent{App: env.app, Event: router.Event{Request: req}}

	if _, err := apis.StartHostedErasure(e, apis.HostedErasureStart{Subject: env.user}); err == nil {
		t.Fatal("the 21st start in an hour was accepted")
	}
}
