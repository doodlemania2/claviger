package apis_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/doodlemania2/claviger/apis"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/hook"
)

// pausedMux builds a second mux on the env's app whose requests to path stop
// right after the account is loaded, until resume is closed.
func pausedMux(t *testing.T, env *ceremonyEnv, path string) (h http.Handler, loaded, resume chan struct{}) {
	t.Helper()

	loaded, resume = make(chan struct{}), make(chan struct{})

	r, err := apis.NewRouter(env.app)
	if err != nil {
		t.Fatal(err)
	}

	r.Bind(&hook.Handler[*core.RequestEvent]{
		Func: func(re *core.RequestEvent) error {
			if re.Request.URL.Path == path && re.Auth != nil {
				close(loaded)
				<-resume
			}

			return re.Next()
		},
		Priority: 100,
	})

	h, err = r.BuildMux()
	if err != nil {
		t.Fatal(err)
	}

	return h, loaded, resume
}

// A credential insert that authenticated before a takeover must not land
// after it: the pre-registerer's request carries the old token key.
func TestAPIKeyCreateRacingTheTakeoverIsRefused(t *testing.T) {
	t.Parallel()

	env := newCeremonyEnv(t)

	user, err := env.app.FindAuthRecordByEmail("users", "test@example.com")
	if err != nil {
		t.Fatal(err)
	}

	user.SetVerified(false)
	if err := env.app.Save(user); err != nil {
		t.Fatal(err)
	}

	token, _ := user.NewAuthToken()
	mux, loaded, resume := pausedMux(t, env, "/api/apikeys")

	done := make(chan string, 1)
	go func() {
		req := httptest.NewRequest(http.MethodPost, "/api/apikeys", strings.NewReader(`{"name":"squat","scopes":["collection:users:read"]}`))
		req.Header.Set("content-type", "application/json")
		req.Header.Set("Authorization", token)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		done <- strings.TrimSpace(strings.Join([]string{http.StatusText(rec.Code), rec.Body.String()}, " "))
	}()

	select {
	case <-loaded:
	case <-time.After(5 * time.Second):
		t.Fatal("the request never reached the handler")
	}

	reset, _ := user.NewPasswordResetToken()
	status, body := env.do(http.MethodPost, "/api/collections/users/confirm-password-reset", map[string]any{
		"token": reset, "password": "brandnewpass1", "passwordConfirm": "brandnewpass1",
	}, "")
	if status != http.StatusNoContent {
		t.Fatalf("takeover: %d %v", status, body)
	}

	close(resume)

	select {
	case code := <-done:
		if !strings.HasPrefix(code, http.StatusText(http.StatusConflict)) {
			t.Fatalf("the racing API key request: %s, want 409", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the request never finished")
	}

	n, _ := env.app.CountRecords(core.CollectionNameAPIKeys)
	if n != 0 {
		t.Fatalf("%d API key(s) survived the takeover", n)
	}
}
