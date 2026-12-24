package apis_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// A fake Sign in with Apple. The token and revoke endpoints are a plain test
// server (the provider's token URL can be set). The key set has a fixed https
// address, so the dialer of the default transport sends appleid.apple.com to a
// local TLS server. It is set once, before any test runs.

const fakeAppleKid = "fake-apple"

var fakeAppleKey, _ = rsa.GenerateKey(rand.Reader, 2048)

func init() {
	keys := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		pub := fakeAppleKey.PublicKey
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{
			"kty": "RSA", "kid": fakeAppleKid, "use": "sig", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
		}}})
	}))
	keys.StartTLS()

	http.DefaultTransport.(*http.Transport).DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == "appleid.apple.com:443" {
			d := &tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // the local fake

			return d.DialContext(ctx, network, keys.Listener.Addr().String())
		}

		return (&tls.Dialer{}).DialContext(ctx, network, addr)
	}
}

type fakeApple struct {
	srv *httptest.Server

	mu       sync.Mutex
	sub      string // who signs in next
	email    string // "" leaves the claim out
	authTime int64  // 0 leaves the claim out
	fresh    bool   // says that the person signed in just now (unless authTime is set)
	nonce    string // "" repeats the nonce of the request
	codes    map[string]jwt.MapClaims
	revoked  []string
	down     bool
}

func newFakeApple(t *testing.T) *fakeApple {
	t.Helper()

	f := &fakeApple{codes: map[string]jwt.MapClaims{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)

	return f
}

func (f *fakeApple) serve(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()

	f.mu.Lock()
	defer f.mu.Unlock()

	switch r.URL.Path {
	case "/graph/me": // Microsoft's user info
		_ = json.NewEncoder(w).Encode(map[string]any{"id": strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer at-")})
	case "/auth/token":
		claims := f.codes[r.PostForm.Get("code")]
		if claims == nil || r.PostForm.Get("code_verifier") == "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))

			return
		}

		delete(f.codes, r.PostForm.Get("code"))

		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		tok.Header["kid"] = fakeAppleKid
		signed, _ := tok.SignedString(fakeAppleKey)

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "at-" + claims["sub"].(string), "refresh_token": "rt-" + claims["sub"].(string),
			"token_type": "Bearer", "expires_in": 3600, "id_token": signed,
		})
	case "/auth/revoke":
		if f.down {
			w.WriteHeader(http.StatusServiceUnavailable)

			return
		}

		f.revoked = append(f.revoked, r.PostForm.Get("token"))
	}
}

// signIn is what happens at the provider: it reads the authorize URL and
// returns the state and a code.
func (f *fakeApple) signIn(t *testing.T, authURL string) (state, code string) {
	t.Helper()

	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	nonce := f.nonce
	if nonce == "" {
		nonce = u.Query().Get("nonce")
	}

	claims := jwt.MapClaims{
		"iss": "https://appleid.apple.com", "aud": u.Query().Get("client_id"), "sub": f.sub, "nonce": nonce,
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(),
	}
	if f.email != "" {
		claims["email"], claims["email_verified"] = f.email, true
	}
	if f.fresh {
		claims["auth_time"] = time.Now().Unix()
	}
	if f.authTime != 0 {
		claims["auth_time"] = f.authTime
	}

	code = "code-" + u.Query().Get("state")
	f.codes[code] = claims

	return u.Query().Get("state"), code
}

func (f *fakeApple) revocations() []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]string(nil), f.revoked...)
}
