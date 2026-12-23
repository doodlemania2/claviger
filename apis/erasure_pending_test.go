package apis_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/security"
	"github.com/golang-jwt/jwt/v5"
)

// Fork-local: signing in to an account that is due for deletion.

const keepPassword = "a-random-password-nobody-knows"

func (env *hostedErasureEnv) due(t *testing.T) (statusToken string) {
	t.Helper()
	env.policy(t, core.ErasurePolicy{WaitDays: 7})

	c := newBrowser(t)
	ref, token := env.begin(t, env.user)
	env.open(t, c, ref)
	env.prove(t, c, ref)
	env.call(t, c, "account-deletion/confirm", ref, nil)

	if s := env.status(t, token); s != "scheduled" {
		t.Fatalf("status %q", s)
	}

	return token
}

func (env *hostedErasureEnv) signIn(t *testing.T, method string) (int, map[string]any) {
	t.Helper()

	path, body := "auth-with-password", map[string]any{"identity": env.user.Email(), "password": keepPassword}

	if method == "oauth2" {
		_, code := env.apple.signIn(t, "https://appleid.apple.com/auth/authorize?client_id=app.example&state=plain-"+t.Name())
		path, body = "auth-with-oauth2", map[string]any{
			"provider": "apple", "code": code, "codeVerifier": "v", "redirectURL": env.srv.URL + "/api/oauth2-redirect",
		}
	}

	status, out, _ := env.postJSON(t, newBrowser(t), "/api/collections/users/"+path, body)

	return status, out
}

func dueFor(out map[string]any) map[string]any {
	data, _ := out["data"].(map[string]any)
	due, _ := data["erasure"].(map[string]any)

	return due
}

func TestPendingErasureSignInAsksFirst(t *testing.T) {
	t.Parallel()

	for _, method := range []string{"oauth2", "password"} {
		t.Run(method, func(t *testing.T) {
			env := newHostedErasureEnv(t)
			token := env.due(t)

			status, out := env.signIn(t, method)
			due := dueFor(out)

			if status != http.StatusBadRequest || out["token"] != nil || due["code"] != "pending_erasure" || due["until"] == nil {
				t.Fatalf("%d %v", status, out)
			}

			// signing in alone cancels nothing
			if s := env.status(t, token); s != "scheduled" || !core.IsBanned(env.app, env.user) {
				t.Fatalf("status %q", s)
			}

			// the token is no session
			rec, err := env.app.FindAuthRecordByToken(due["keepToken"].(string))
			if err == nil {
				t.Fatalf("the token signs in %s", rec.Id)
			}

			keep := map[string]any{"token": due["keepToken"]}
			if status, out, _ := env.postJSON(t, newBrowser(t), "/api/account-deletion/keep", keep); status != http.StatusOK {
				t.Fatalf("keep: %d %v", status, out)
			}

			if s := env.status(t, token); s != "cancelled" || core.IsBanned(env.app, env.user) {
				t.Fatalf("status %q", s)
			}

			if status, out := env.signIn(t, method); status != http.StatusOK {
				t.Fatalf("the kept account cannot sign in: %d %v", status, out)
			}

			// good for that deletion only
			env.coolDownOver(t)
			env.due(t)

			if status, _, _ := env.postJSON(t, newBrowser(t), "/api/account-deletion/keep", keep); status != http.StatusGone {
				t.Fatalf("an old token stopped a new deletion: %d", status)
			}
		})
	}
}

func TestPendingErasureKeepRefusals(t *testing.T) {
	t.Parallel()

	env := newHostedErasureEnv(t)
	token := env.due(t)
	_, out := env.signIn(t, "password")
	good, _ := dueFor(out)["keepToken"].(string)

	if good == "" {
		t.Fatalf("no token: %v", out)
	}

	rec, err := env.app.FindRecordById("users", env.user.Id)
	if err != nil {
		t.Fatal(err)
	}

	session, _ := rec.NewAuthToken()
	req := core.PendingErasureOf(env.app, rec)

	// signed with the account's own key, but not for this
	signed := func(kind, request string) string {
		token, err := security.NewJWT(jwt.MapClaims{
			"type": kind, "collectionId": rec.Collection().Id, "id": rec.Id, "request": request,
		}, rec.TokenKey()+rec.Collection().AuthToken.Secret, time.Minute)
		if err != nil {
			t.Fatal(err)
		}

		return token
	}

	for name, bad := range map[string]string{
		"another type": signed("auth", req.Id), "another deletion": signed("erasureKeep", "otherotherother"),
		"empty": "", "garbage": "a.b.c", "a session": session, "another signature": good[:len(good)-6] + "AAAAAA",
	} {
		if status, _, _ := env.postJSON(t, newBrowser(t), "/api/account-deletion/keep", map[string]any{"token": bad}); status != http.StatusGone {
			t.Errorf("%s: %d", name, status)
		}
	}

	form, err := http.Post(env.srv.URL+"/api/account-deletion/keep", "text/plain", strings.NewReader(`{"token":"`+good+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = form.Body.Close()

	if form.StatusCode != http.StatusGone {
		t.Errorf("a form: %d", form.StatusCode)
	}

	if s := env.status(t, token); s != "scheduled" {
		t.Fatalf("status %q", s)
	}
}

func TestPendingErasureIsNotOfferedForAnotherBan(t *testing.T) {
	t.Parallel()

	env := newHostedErasureEnv(t)
	env.due(t)

	ban, err := env.app.FindFirstRecordByFilter(core.CollectionNameBans, "recordRef = {:id}", dbx.Params{"id": env.user.Id})
	if err != nil {
		t.Fatal(err)
	}

	ban.Set("reason", "abuse")

	if err := env.app.SaveNoValidate(ban); err != nil {
		t.Fatal(err)
	}

	if status, out := env.signIn(t, "password"); status != http.StatusBadRequest || dueFor(out) != nil {
		t.Fatalf("%d %v", status, out)
	}

	// and a wrong password learns nothing
	if _, out, _ := env.postJSON(t, newBrowser(t), "/api/collections/users/auth-with-password",
		map[string]any{"identity": env.user.Email(), "password": "wrong"}); dueFor(out) != nil {
		t.Fatalf("%v", out)
	}
}
