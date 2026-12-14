package apis_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/apis"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
)

// covMux builds the full router of the app (TDP-1047 coverage tests).
func covMux(t testing.TB, app core.App) http.Handler {
	t.Helper()

	baseRouter, err := apis.NewRouter(app)
	if err != nil {
		t.Fatal(err)
	}

	var mux http.Handler

	serveEvent := &core.ServeEvent{App: app, Router: baseRouter}
	if err := app.OnServe().Trigger(serveEvent, func(e *core.ServeEvent) error {
		m, err := e.Router.BuildMux()
		mux = m

		return err
	}); err != nil {
		t.Fatal(err)
	}

	return mux
}

func covApp(t testing.TB) *tests.TestApp {
	t.Helper()

	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(app.Cleanup)

	return app
}

// covDo sends a JSON request and returns the recorder.
func covDo(mux http.Handler, method, url, body, token string, headers ...string) *httptest.ResponseRecorder {
	var req *http.Request
	if body == "" {
		req = httptest.NewRequest(method, url, nil)
	} else {
		req = httptest.NewRequest(method, url, strings.NewReader(body))
		req.Header.Set("content-type", "application/json")
	}

	if token != "" {
		req.Header.Set("Authorization", token)
	}

	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	return rec
}
