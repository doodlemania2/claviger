package auth_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/tools/auth"
)

// fork-local: revoking a Sign in with Apple token.

func appleRevoker(t *testing.T, tokenURL string) auth.TokenRevoker {
	t.Helper()

	p, err := auth.NewProviderByName(auth.NameApple)
	if err != nil {
		t.Fatal(err)
	}

	p.SetClientId("app.example")
	p.SetClientSecret("signed-secret")

	if tokenURL != "" {
		p.SetTokenURL(tokenURL)
	}

	r, ok := p.(auth.TokenRevoker)
	if !ok {
		t.Fatal("the Apple provider must implement TokenRevoker")
	}

	return r
}

func TestAppleRevokeTokenSendsTheDocumentedForm(t *testing.T) {
	var got url.Values

	path, method := "", ""
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		got, path, method = r.PostForm, r.URL.RequestURI(), r.Method
	}))
	defer srv.Close()

	if err := appleRevoker(t, srv.URL+"/auth/token").RevokeToken(context.Background(), "rt-1", "refresh_token"); err != nil {
		t.Fatal(err)
	}

	if method != http.MethodPost || path != "/auth/revoke" {
		t.Fatalf("got %s %s", method, path)
	}

	for k, want := range map[string]string{
		"client_id": "app.example", "client_secret": "signed-secret", "token": "rt-1", "token_type_hint": "refresh_token",
	} {
		if got.Get(k) != want {
			t.Errorf("%s = %q, want %q", k, got.Get(k), want)
		}
	}
}

func TestAppleRevokeTokenErrorsNeverCarryTheToken(t *testing.T) {
	const secret = "rt-very-secret"

	for name, c := range map[string]struct {
		handler http.HandlerFunc
		status  int
		code    string
	}{
		"apple error": {func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
		}, 400, "invalid_client"},
		"an error that echoes the token": {func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"bad token ` + secret + `"}`))
		}, 400, ""},
		"not json": {func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(secret))
		}, 502, ""},
		"a redirect is not followed": {func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
		}, 307, ""},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(c.handler)
			defer srv.Close()

			err := appleRevoker(t, srv.URL+"/auth/token").RevokeToken(context.Background(), secret, "refresh_token")

			var re *auth.RevokeError
			if !errors.As(err, &re) || re.Status != c.status || re.Code != c.code {
				t.Fatalf("got %#v", err)
			}

			if strings.Contains(err.Error(), secret) {
				t.Fatalf("the error carries the token: %v", err)
			}
		})
	}
}

func TestAppleRevokeTokenUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()

	err := appleRevoker(t, srv.URL+"/auth/token").RevokeToken(context.Background(), "rt-1", "refresh_token")

	var re *auth.RevokeError
	if !errors.As(err, &re) || re.Status != 0 || re.Code != "unreachable" {
		t.Fatalf("got %#v", err)
	}
}

func TestOnlyAppleRevokes(t *testing.T) {
	for name, factory := range auth.Providers {
		if _, ok := factory().(auth.TokenRevoker); ok != (name == auth.NameApple) {
			t.Errorf("%s: TokenRevoker = %v", name, ok)
		}
	}
}
