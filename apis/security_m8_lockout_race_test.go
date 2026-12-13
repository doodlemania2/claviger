package apis_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/doodlemania2/claviger/apis"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
)

// M8: the lockout must allow at most MaxFailures password verdicts per window
// however many requests are in flight at once.
func TestAccountLockoutIsAtomicUnderConcurrency(t *testing.T) {
	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(app.Cleanup)

	const max = 5
	app.Settings().AccountLockout = core.AccountLockoutConfig{MaxFailures: max, WindowSeconds: 300}
	if err := app.Save(app.Settings()); err != nil {
		t.Fatal(err)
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

	const burst = 40
	var wg sync.WaitGroup
	start := make(chan struct{})
	codes := make(chan int, burst)
	for i := 0; i < burst; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/api/collections/clients/auth-with-password",
				strings.NewReader(`{"identity":"test@example.com","password":"wrong-guess"}`))
			req.Header.Set("content-type", "application/json")
			mux.ServeHTTP(rec, req)
			codes <- rec.Code
		}()
	}
	close(start)
	wg.Wait()
	close(codes)

	verdicts, locked := 0, 0
	for c := range codes {
		switch c {
		case http.StatusBadRequest:
			verdicts++
		case http.StatusTooManyRequests:
			locked++
		default:
			t.Fatalf("unexpected status %d", c)
		}
	}
	if verdicts > max {
		t.Fatalf("%d password verdicts in one window, the limit is %d (locked: %d)", verdicts, max, locked)
	}
	if verdicts+locked != burst {
		t.Fatalf("lost responses: %d + %d != %d", verdicts, locked, burst)
	}
}
