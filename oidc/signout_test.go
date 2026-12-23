package oidc_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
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

func TestLogoutVoidsARequestThatWaitsForConsent(t *testing.T) {
	e := newEnv(t)
	first, _ := e.createClient(map[string]any{"public": true, "firstParty": true})
	third, _ := e.createClient(map[string]any{"public": true, "name": "Third"})

	b := e.browser()
	tok := e.mustExchange(first, "", b.login(first, authOpts{}))

	reqID, _ := b.startAuthorize(third, authOpts{})
	if loc := b.do("GET", "/oidc/login?authRequestID="+reqID, nil, nil).Header().Get("Location"); !strings.HasPrefix(loc, "/oidc/consent") {
		t.Fatalf("expected the consent page, got %q", loc)
	}

	if rec := postHint(e.browser(), tok["id_token"].(string)); rec.Code != http.StatusFound {
		t.Fatalf("end_session: %d", rec.Code)
	}

	if status, out := b.json("POST", "/oidc/consent", map[string]any{"authRequestID": reqID, "allow": true}, nil); status == 200 {
		t.Fatalf("a request of an ended session was approved: %v", out)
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
