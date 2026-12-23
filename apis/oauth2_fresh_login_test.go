package apis

import (
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/oauth2"
)

func TestOAuth2FreshLoginOptions(t *testing.T) {
	t.Parallel()

	for provider, want := range map[string][2]string{
		"microsoft": {"login", ""}, "oidc": {"login", "0"}, "oidc2": {"login", "0"}, "oidc3": {"login", "0"},
		"google": {"select_account", ""}, "apple": {"", ""}, "github": {"", ""},
	} {
		conf := oauth2.Config{Endpoint: oauth2.Endpoint{AuthURL: "https://idp.example/authorize"}}
		u, _ := url.Parse(conf.AuthCodeURL("s", oauth2FreshLoginOptions(provider)...))

		if q := u.Query(); q.Get("prompt") != want[0] || q.Get("max_age") != want[1] {
			t.Errorf("%s: %s", provider, u)
		}
	}
}

func TestOAuth2FreshLogin(t *testing.T) {
	t.Parallel()

	left := time.Now()

	for name, c := range map[string]struct {
		provider string
		claims   jwt.MapClaims
		fresh    bool
		err      error
	}{
		"microsoft, new sign-in":     {"microsoft", jwt.MapClaims{"nonce": "n", "auth_time": left.Unix() + 5}, true, nil},
		"microsoft, live session":    {"microsoft", jwt.MapClaims{"nonce": "n", "auth_time": left.Add(-time.Hour).Unix()}, false, errOAuth2FreshLoginStale},
		"microsoft, does not say":    {"microsoft", jwt.MapClaims{"nonce": "n"}, false, nil},
		"oidc, live session":         {"oidc", jwt.MapClaims{"nonce": "n", "auth_time": left.Add(-time.Hour).Unix()}, false, errOAuth2FreshLoginStale},
		"oidc, new sign-in":          {"oidc", jwt.MapClaims{"nonce": "n", "auth_time": left.Unix()}, true, nil},
		"google is never certain":    {"google", jwt.MapClaims{"nonce": "n", "auth_time": left.Unix()}, false, nil},
		"the nonce of another":       {"oidc", jwt.MapClaims{"nonce": "m", "auth_time": left.Unix()}, false, errOAuth2FreshLoginInvalid},
		"no nonce":                   {"oidc", jwt.MapClaims{"auth_time": left.Unix()}, false, errOAuth2FreshLoginInvalid},
		"no id_token (plain OAuth2)": {"github", nil, false, nil},
	} {
		token := &oauth2.Token{}

		if c.claims != nil {
			raw, err := jwt.NewWithClaims(jwt.SigningMethodHS256, c.claims).SignedString([]byte("k"))
			if err != nil {
				t.Fatal(err)
			}

			token = token.WithExtra(map[string]any{"id_token": raw})
		}

		if fresh, err := oauth2FreshLogin(c.provider, token, "n", left); fresh != c.fresh || !errors.Is(err, c.err) {
			t.Errorf("%s: %v %v", name, fresh, err)
		}
	}
}
