package apis_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/doodlemania2/claviger/apis"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
	"github.com/doodlemania2/claviger/tools/hook"
)

func lockoutMux(t *testing.T, max int, pre func(app *tests.TestApp)) (*tests.TestApp, http.Handler) {
	t.Helper()

	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(app.Cleanup)

	app.Settings().AccountLockout = core.AccountLockoutConfig{MaxFailures: max, WindowSeconds: 300}
	if err := app.Save(app.Settings()); err != nil {
		t.Fatal(err)
	}
	if pre != nil {
		pre(app)
	}

	baseRouter, err := apis.NewRouter(app)
	if err != nil {
		t.Fatal(err)
	}
	var mux http.Handler
	if err := app.OnServe().Trigger(&core.ServeEvent{App: app, Router: baseRouter}, func(e *core.ServeEvent) error {
		m, err := e.Router.BuildMux()
		mux = m
		return err
	}); err != nil {
		t.Fatal(err)
	}

	return app, mux
}

func lockoutPost(mux http.Handler, identity, password string) int {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/collections/clients/auth-with-password",
		strings.NewReader(`{"identity":"`+identity+`","password":"`+password+`"}`))
	req.Header.Set("content-type", "application/json")
	mux.ServeHTTP(rec, req)

	return rec.Code
}

// A sign-in that is still hashing must not hold anything the next sign-in of
// the same (or a colliding) identity waits for: the old per-identity mutex let
// an attacker queue a victim's sign-in behind an unlimited number of requests.
func TestLockoutDoesNotHoldALockWhileHashing(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once

	_, mux := lockoutMux(t, 5, func(app *tests.TestApp) {
		app.OnRecordAuthWithPasswordRequest().Bind(&hook.Handler[*core.RecordAuthWithPasswordRequestEvent]{
			Id: "test-block-first",
			Func: func(e *core.RecordAuthWithPasswordRequestEvent) error {
				blocked := false
				once.Do(func() { blocked = true })
				if blocked {
					close(entered)
					<-release // the first request is stuck in the verdict, like a slow bcrypt
				}
				return e.Next()
			},
		})
	})

	first := make(chan int, 1)
	go func() { first <- lockoutPost(mux, "test@example.com", "wrong-1") }()
	<-entered

	second := make(chan int, 1)
	go func() { second <- lockoutPost(mux, "test@example.com", "1234567890") }()

	select {
	case code := <-second:
		if code != http.StatusOK {
			t.Fatalf("the second sign-in must be answered while the first is hashing, got %d", code)
		}
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("the second sign-in of the identity waits for the first: a lock is held across the hash")
	}

	close(release)
	if code := <-first; code != http.StatusBadRequest {
		t.Fatalf("first: %d", code)
	}
}

// Successful sign-ins give their reserved slot back, so honest use never
// spends the budget; failures keep theirs.
func TestLockoutSuccessRefundsItsSlot(t *testing.T) {
	_, mux := lockoutMux(t, 2, nil)

	for i := 0; i < 6; i++ {
		if code := lockoutPost(mux, "test@example.com", "1234567890"); code != http.StatusOK {
			t.Fatalf("success %d: %d", i, code)
		}
	}
	for i := 0; i < 2; i++ {
		if code := lockoutPost(mux, "test@example.com", "wrong"); code != http.StatusBadRequest {
			t.Fatalf("failure %d: %d", i, code)
		}
	}
	if code := lockoutPost(mux, "test@example.com", "1234567890"); code != http.StatusTooManyRequests {
		t.Fatalf("locked after the failures: %d", code)
	}
}
