package oidc_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/oidc"
	"github.com/go-jose/go-jose/v4"
)

var formType = map[string]string{"Content-Type": "application/x-www-form-urlencoded"}

// postHint is the logout an app's server or a phone app makes: a form POST
// with nothing but the id_token_hint in the body.
func postHint(b *browser, idToken string) *httptest.ResponseRecorder {
	return b.do(http.MethodPost, "/oidc/end_session", formType, strings.NewReader(url.Values{"id_token_hint": {idToken}}.Encode()))
}

func (e *env) sidOf(tok map[string]any) string {
	_, claims := decodeJWT(e.t, tok["id_token"].(string))

	return claims["sid"].(string)
}

func (e *env) alive(sid string) bool {
	return core.ValidateSession(e.app, sid, e.user().Collection().Id, e.user().Id) == nil
}

// signInAgain signs the same account in once more in the same browser (the
// single sign-on cookie stays) and returns the tokens.
func (b *browser) signInAgain(clientID string) map[string]any {
	b.env.t.Helper()

	reqID, p := b.startAuthorize(clientID, authOpts{extra: url.Values{"prompt": {"login"}}})

	status, out := b.finish(reqID, b.signInToken(reqID))
	if status != 200 {
		b.env.t.Fatalf("finish: %d %v", status, out)
	}

	return b.env.mustExchange(clientID, "", loginResult{code: b.resume(out["redirect"].(string)).Query().Get("code"), pkce: p})
}

// ---- a code outlives its session (item 2) --------------------------------

func TestCodeOfAnEndedSessionIsRefused(t *testing.T) {
	e := newEnv(t)
	a, _ := e.createClient(map[string]any{"public": true, "firstParty": true})

	t.Run("after a logout", func(t *testing.T) {
		b := e.browser()
		tok := e.mustExchange(a, "", b.login(a, authOpts{}))

		// a second code of the same session, not exchanged yet
		target, p := b.authorizeURL(a, authOpts{})
		login := b.do("GET", target, nil, nil).Header().Get("Location")
		code := b.resume(b.do("GET", login, nil, nil).Header().Get("Location")).Query().Get("code")

		if code == "" {
			t.Fatal("no silent code")
		}

		if rec := postHint(e.browser(), tok["id_token"].(string)); rec.Code != http.StatusFound {
			t.Fatalf("end_session: %d %s", rec.Code, rec.Body.String())
		}

		var open int
		if err := e.app.DB().NewQuery("SELECT COUNT(*) FROM {{" + core.CollectionNameOAuthRequests + "}} WHERE [[sid]] = {:sid} AND [[status]] = 'done' AND [[codeUsed]] = FALSE").
			Bind(dbx.Params{"sid": e.sidOf(tok)}).Row(&open); err != nil || open != 0 {
			t.Errorf("the logout must void the unused code, %d left (%v)", open, err)
		}

		if status, out := e.exchange(a, "", loginResult{code: code, pkce: p}); status == 200 {
			t.Fatalf("a code issued before the logout was exchanged after it: %v", out["token_type"])
		}
	})

	// every other way a session ends (the person's session list, a password
	// change, an administrator) does not know about codes
	t.Run("after a revocation elsewhere", func(t *testing.T) {
		r := e.browser().login(a, authOpts{})

		if _, err := core.RevokeSessions(e.app, e.user().Collection().Id, e.user().Id, "revoked by user", ""); err != nil {
			t.Fatal(err)
		}

		if status, _ := e.exchange(a, "", r); status == 200 {
			t.Fatal("a code of a revoked session was exchanged")
		}
	})
}

func TestAnEndedSessionCannotConsent(t *testing.T) {
	for name, end := range map[string]func(e *env, tok map[string]any) error{
		"after a logout": func(e *env, tok map[string]any) error {
			postHint(e.browser(), tok["id_token"].(string))

			return nil
		},
		// nothing marks the request then
		"after a revocation elsewhere": func(e *env, _ map[string]any) error {
			_, err := core.RevokeSessions(e.app, e.user().Collection().Id, e.user().Id, "revoked by user", "")

			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			first, _ := e.createClient(map[string]any{"public": true, "firstParty": true})
			third, _ := e.createClient(map[string]any{"public": true, "name": "Third"})

			b := e.browser()
			tok := e.mustExchange(first, "", b.login(first, authOpts{}))

			reqID, _ := b.startAuthorize(third, authOpts{})
			if loc := b.do("GET", "/oidc/login?authRequestID="+reqID, nil, nil).Header().Get("Location"); !strings.HasPrefix(loc, "/oidc/consent") {
				t.Fatalf("expected the consent page, got %q", loc)
			}

			if err := end(e, tok); err != nil || e.alive(e.sidOf(tok)) {
				t.Fatalf("the session goes on: %v", err)
			}

			if status, out := b.json("POST", "/oidc/consent", map[string]any{"authRequestID": reqID, "allow": true}, nil); status == 200 {
				t.Fatalf("a request of an ended session was approved: %v", out)
			}

			if n, err := e.app.CountRecords(core.CollectionNameOAuthConsents); err != nil || n != 0 {
				t.Fatalf("%d consents were stored (%v)", n, err)
			}
		})
	}
}

// ---- an older hint (item 3) ------------------------------------------------

func TestEndSessionWithAnOlderHint(t *testing.T) {
	e := newEnv(t)
	a, _ := e.createClient(map[string]any{"public": true, "firstParty": true})

	t.Run("the browser's newer sign-in of the account ends too", func(t *testing.T) {
		b := e.browser()
		older := e.mustExchange(a, "", b.login(a, authOpts{}))
		newer := b.signInAgain(a)
		phone := e.mustExchange(a, "", e.browser().login(a, authOpts{}))

		rec := b.do("GET", "/oidc/end_session?"+url.Values{"id_token_hint": {older["id_token"].(string)}}.Encode(), nil, nil)
		if rec.Code != http.StatusFound {
			t.Fatalf("end_session: %d %s", rec.Code, rec.Body.String())
		}

		if e.alive(e.sidOf(older)) || e.alive(e.sidOf(newer)) {
			t.Errorf("older alive: %v, newer alive: %v", e.alive(e.sidOf(older)), e.alive(e.sidOf(newer)))
		}

		if out := b.authorizeSilently(a, authOpts{}); out.kind != "login" {
			t.Errorf("the next sign-in in this browser must ask, got %s", out.kind)
		}

		if !e.alive(e.sidOf(phone)) {
			t.Error("a sign-in on another device ended")
		}
	})

	t.Run("without the cookie only the hinted session ends", func(t *testing.T) {
		b := e.browser()
		older := e.mustExchange(a, "", b.login(a, authOpts{}))
		newer := b.signInAgain(a)

		if rec := postHint(e.browser(), older["id_token"].(string)); rec.Code != http.StatusFound {
			t.Fatalf("end_session: %d", rec.Code)
		}

		if e.alive(e.sidOf(older)) || !e.alive(e.sidOf(newer)) {
			t.Fatal("an old ID token alone must end its own session and no other")
		}
	})

	t.Run("another account of the browser stays", func(t *testing.T) {
		b := e.browser()
		older := e.mustExchange(a, "", b.login(a, authOpts{}))

		// make the browser's entry somebody else's
		if _, err := e.app.DB().NewQuery("UPDATE {{" + core.CollectionNameOAuthSso + "}} SET [[subject]] = 'someone_else000' WHERE [[sid]] = {:sid}").
			Bind(dbx.Params{"sid": e.sidOf(older)}).Execute(); err != nil {
			t.Fatal(err)
		}

		phone := e.mustExchange(a, "", e.browser().login(a, authOpts{}))
		before := ssoRowCount(t, e)

		if rec := b.do("POST", "/oidc/end_session", formType,
			strings.NewReader(url.Values{"id_token_hint": {phone["id_token"].(string)}}.Encode())); rec.Code != http.StatusFound {
			t.Fatalf("end_session: %d", rec.Code)
		}

		if !e.alive(e.sidOf(older)) || ssoRowCount(t, e) != before-1 {
			t.Fatal("only the hinted account may leave the browser")
		}
	})
}

// asOld makes an ID token one that was issued some time ago (and expired).
func (e *env) asOld(tok map[string]any, d time.Duration) string {
	return e.resign(tok["id_token"].(string), func(c map[string]any) {
		c["iat"], c["exp"] = time.Now().Add(-d).Unix(), time.Now().Add(time.Minute-d).Unix()
	})
}

// A link on any page can carry an old ID token (from the browser's history,
// say) here together with the cookie. It ends its own session; for the newer
// one the person is asked.
func TestEndSessionWithAnOldHintAsks(t *testing.T) {
	const bye = "https://app.example.net/bye"

	e := newEnv(t)
	a, _ := e.createClient(map[string]any{"public": true, "firstParty": true, "postLogoutUris": []string{bye}})

	twice := func() (*browser, map[string]any, map[string]any) {
		b := e.browser()
		older := e.mustExchange(a, "", b.login(a, authOpts{}))

		return b, older, b.signInAgain(a)
	}
	get := func(b *browser, hint string) string {
		q := url.Values{"id_token_hint": {hint}, "post_logout_redirect_uri": {bye}, "state": {"st-1"}}

		rec := b.do("GET", "/oidc/end_session?"+q.Encode(), nil, nil)
		if rec.Code != http.StatusFound {
			t.Fatalf("end_session: %d %s", rec.Code, rec.Body.String())
		}

		return rec.Header().Get("Location")
	}

	t.Run("an old hint", func(t *testing.T) {
		b, older, newer := twice()
		loc := get(b, e.asOld(older, 61*time.Minute))

		if e.alive(e.sidOf(older)) || !e.alive(e.sidOf(newer)) {
			t.Fatalf("older alive: %v, newer alive: %v", e.alive(e.sidOf(older)), e.alive(e.sidOf(newer)))
		}

		page := b.do("GET", loc, nil, nil)

		m := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(page.Body.String())
		if !strings.HasPrefix(loc, "/oidc/end_session?") || m == nil {
			t.Fatalf("expected the confirmation page: %s %d", loc, page.Code)
		}

		form := url.Values{"csrf": {m[1]}, "post_logout_redirect_uri": {bye}, "state": {"st-1"}, "client_id": {a}}
		for k := range form {
			if !strings.Contains(page.Body.String(), `name="`+k+`" value="`+form.Get(k)+`"`) {
				t.Errorf("%s was lost on the way", k)
			}
		}

		rec := b.do("POST", "/oidc/end_session", formType, strings.NewReader(form.Encode()))
		if rec.Header().Get("Location") != bye+"?state=st-1" || e.alive(e.sidOf(newer)) {
			t.Fatalf("confirmed: %d %q, newer alive %v", rec.Code, rec.Header().Get("Location"), e.alive(e.sidOf(newer)))
		}
	})

	t.Run("a hint of this hour", func(t *testing.T) {
		b, older, newer := twice()
		if loc := get(b, e.asOld(older, 59*time.Minute)); loc != bye+"?state=st-1" || e.alive(e.sidOf(newer)) {
			t.Fatalf("%s, newer alive %v", loc, e.alive(e.sidOf(newer)))
		}
	})

	t.Run("an old hint of the browser's current sign-in", func(t *testing.T) {
		b, _, newer := twice()
		if loc := get(b, e.asOld(newer, 10*time.Hour)); loc != bye+"?state=st-1" || e.alive(e.sidOf(newer)) {
			t.Fatalf("%s, alive %v", loc, e.alive(e.sidOf(newer)))
		}
	})

	t.Run("an old hint in a POST from this site", func(t *testing.T) {
		b, older, newer := twice()
		if rec := postHint(b, e.asOld(older, 10*time.Hour)); rec.Header().Get("Location") != "/oidc/logged-out" || e.alive(e.sidOf(newer)) {
			t.Fatalf("%d %s, newer alive %v", rec.Code, rec.Header().Get("Location"), e.alive(e.sidOf(newer)))
		}
	})
}

// Record ids are unique per collection only.
func TestEndSessionHintIsOfOneCollection(t *testing.T) {
	e := newEnv(t)
	a, _ := e.createClient(map[string]any{"public": true, "firstParty": true})

	b := e.browser()
	older := e.mustExchange(a, "", b.login(a, authOpts{}))
	newer := b.signInAgain(a)

	if _, err := e.app.DB().NewQuery("UPDATE {{" + core.CollectionNameOAuthSso + "}} SET [[collectionRef]] = 'another_type000' WHERE [[sid]] = {:sid}").
		Bind(dbx.Params{"sid": e.sidOf(newer)}).Execute(); err != nil {
		t.Fatal(err)
	}

	if rec := postHint(b, older["id_token"].(string)); rec.Code != http.StatusFound {
		t.Fatalf("end_session: %d", rec.Code)
	}

	if e.alive(e.sidOf(older)) || !e.alive(e.sidOf(newer)) {
		t.Fatal("the same id in another collection is another account")
	}
}

// What a device got through the browser's session, a logout there takes back.
func TestLogoutAndDevices(t *testing.T) {
	e := newEnv(t)
	client, _ := deviceClient(e, map[string]any{"public": true})
	web, _ := e.createClient(map[string]any{"public": true, "firstParty": true})

	b := e.browser()
	tok := e.mustExchange(web, "", b.login(web, authOpts{}))
	account := ssoIDOf(t, e, e.user().Id)

	start := func() (deviceAuth, string) {
		d := e.mustDeviceStart(client, "", "openid offline_access")
		ref, _ := b.enterCode(d.userCode)
		b.mustJSON("/oidc/account/select", map[string]any{"flow": "device", "ref": ref, "account": account}, "")

		return d, ref
	}
	approve := func(ref string) {
		if status, out := b.decide(ref, true); status != 200 {
			t.Fatalf("approve: %d %v", status, out)
		}
	}

	collected, ref := start()
	approve(ref)
	e.rewindPolls()

	status, tv := e.devicePoll(client, "", collected)
	if status != 200 {
		t.Fatalf("poll: %d %v", status, tv)
	}

	approved, ref := start()
	approve(ref)

	waiting, waitingRef := start()

	if rec := postHint(e.browser(), tok["id_token"].(string)); rec.Code != http.StatusFound {
		t.Fatalf("end_session: %d", rec.Code)
	}

	if status, _ := b.decide(waitingRef, true); status == 200 {
		t.Error("a device was approved after the sign-in ended")
	}

	e.rewindPolls()

	for what, d := range map[string]deviceAuth{"approved": approved, "waiting for approval": waiting} {
		if status, out := e.devicePoll(client, "", d); status == 200 || out["error"] != "access_denied" {
			t.Errorf("%s: %d %v", what, status, out)
		}
	}

	// docs/oidc.md: its tokens carry the sid of the sign-in that approved it
	if status, _ := e.refresh(client, "", tv["refresh_token"].(string)); status == 200 {
		t.Error("the device's tokens outlived their session")
	}
}

// ---- what the confirmation page says (item 4) ------------------------------

func TestEndSessionConfirmationSaysEveryApp(t *testing.T) {
	e := newEnv(t)
	a, _ := e.createClient(map[string]any{"public": true, "firstParty": true})

	b := e.browser()
	b.login(a, authOpts{})

	seen := map[string]string{}

	for _, lang := range []string{"en", "ar", "es", "fr", "ko", "pt-BR", "tl", "vi", "zh-Hans"} {
		body := b.do("GET", "/oidc/end_session", map[string]string{"Accept-Language": lang}, nil).Body.String()

		_, rest, ok := strings.Cut(body, `<p class="sub" id="scope">`)
		note, _, _ := strings.Cut(rest, "</p>")

		if !ok || note == "" || strings.Contains(note, "oidc.") {
			t.Fatalf("%s: no note on the page:\n%s", lang, body)
		}

		if other, dup := seen[note]; dup {
			t.Errorf("%s shows the text of %s", lang, other)
		}

		seen[note] = lang
	}

	if seen["You will be signed out of every app that uses this sign-in page in this browser."] != "en" {
		t.Errorf("unexpected English text: %v", seen)
	}
}

// ---- the background logout of apps (item 5) --------------------------------

func TestEndSessionFormPostWithOnlyTheHint(t *testing.T) {
	e := newEnv(t)
	a, _ := e.createClient(map[string]any{"public": true, "firstParty": true})

	signIn := func() (map[string]any, string) {
		tok := e.mustExchange(a, "", e.browser().login(a, authOpts{}))

		return tok, e.sidOf(tok)
	}

	loggedOut := func(t *testing.T, rec *httptest.ResponseRecorder, sid string) {
		t.Helper()

		if loc := rec.Header().Get("Location"); rec.Code != http.StatusFound || loc != "/oidc/logged-out" {
			t.Fatalf("end_session: %d %q %s", rec.Code, loc, rec.Body.String())
		}

		if e.alive(sid) {
			t.Fatal("the session survived")
		}
	}

	t.Run("a current token", func(t *testing.T) {
		tok, sid := signIn()
		loggedOut(t, postHint(e.browser(), tok["id_token"].(string)), sid)

		if status, _ := e.refresh(a, "", tok["refresh_token"].(string)); status == 200 {
			t.Fatal("the refresh token survived")
		}
	})

	t.Run("an expired token", func(t *testing.T) {
		tok, sid := signIn()
		hint := e.resign(tok["id_token"].(string), func(c map[string]any) {
			c["iat"], c["exp"] = time.Now().Add(-48*time.Hour).Unix(), time.Now().Add(-47*time.Hour).Unix()
		})

		loggedOut(t, postHint(e.browser(), hint), sid)
	})

	t.Run("a token somebody else signed", func(t *testing.T) {
		tok, sid := signIn()
		raw := tok["id_token"].(string)
		forged := raw[:strings.LastIndex(raw, ".")+1] + strings.Repeat("A", 342)

		if rec := postHint(e.browser(), forged); rec.Code != http.StatusBadRequest || !e.alive(sid) {
			t.Fatalf("a forged hint: %d, session alive %v", rec.Code, e.alive(sid))
		}
	})

	t.Run("a token of a rotated key", func(t *testing.T) {
		inGrace, inGraceSid := signIn()
		retired, retiredSid := signIn()

		if _, err := oidc.NewStore(e.app).RotateKeys(context.Background(), nil, time.Hour); err != nil {
			t.Fatal(err)
		}

		loggedOut(t, postHint(e.browser(), inGrace["id_token"].(string)), inGraceSid)

		if _, err := e.app.NonconcurrentDB().NewQuery("UPDATE {{" + core.CollectionNameSigningKeys + "}} SET [[retiresAt]] = {:t} WHERE [[retiresAt]] != ''").
			Bind(dbx.Params{"t": time.Now().Add(-time.Minute).UTC().Format("2006-01-02 15:04:05.000Z")}).Execute(); err != nil {
			t.Fatal(err)
		}

		rec := postHint(e.browser(), retired["id_token"].(string))
		if rec.Code != http.StatusBadRequest || rec.Header().Get("Location") != "" || !e.alive(retiredSid) {
			t.Fatalf("a hint of a retired key: %d %q, session alive %v", rec.Code, rec.Header().Get("Location"), e.alive(retiredSid))
		}
	})
}

// resign changes the claims of a token and signs it with the provider's key.
func (e *env) resign(token string, change func(map[string]any)) string {
	e.t.Helper()

	_, claims := decodeJWT(e.t, token)
	change(claims)

	key, err := oidc.NewStore(e.app).SigningKey(context.Background())
	if err != nil {
		e.t.Fatal(err)
	}

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: key.SignatureAlgorithm(), Key: jose.JSONWebKey{Key: key.Key(), KeyID: key.ID()}}, nil)
	if err != nil {
		e.t.Fatal(err)
	}

	payload, err := json.Marshal(claims)
	if err != nil {
		e.t.Fatal(err)
	}

	jws, err := signer.Sign(payload)
	if err != nil {
		e.t.Fatal(err)
	}

	out, err := jws.CompactSerialize()
	if err != nil {
		e.t.Fatal(err)
	}

	return out
}
