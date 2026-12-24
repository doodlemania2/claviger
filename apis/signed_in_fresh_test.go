package apis_test

import (
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/doodlemania2/claviger/apis"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
	"github.com/doodlemania2/claviger/tools/router"
	"github.com/doodlemania2/claviger/tools/security"
)

// A demanding request accepts a session only with a token that was checked for
// exactly that request.
func TestSignedInFreshFor(t *testing.T) {
	t.Parallel()

	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	defer app.Cleanup()

	user, err := app.FindAuthRecordByEmail("users", "test@example.com")
	if err != nil {
		t.Fatal(err)
	}

	key := user.TokenKey() + user.Collection().AuthToken.Secret

	token := func(change func(jwt.MapClaims), signingKey string) string {
		claims := jwt.MapClaims{
			core.TokenClaimType: core.TokenTypeAuth, core.TokenClaimId: user.Id,
			core.TokenClaimCollectionId: user.Collection().Id, "freshFor": "this",
		}
		if change != nil {
			change(claims)
		}

		raw, err := security.NewJWT(claims, signingKey, time.Hour)
		if err != nil {
			t.Fatal(err)
		}

		return raw
	}

	for name, tc := range map[string]struct {
		auth  *core.Record
		token string
		key   string
		want  bool
	}{
		"checked for this request":    {user, token(nil, key), "this", true},
		"checked for another request": {user, token(nil, key), "that", false},
		"never checked":               {user, token(func(c jwt.MapClaims) { delete(c, "freshFor") }, key), "this", false},
		"no key asked":                {user, token(func(c jwt.MapClaims) { c["freshFor"] = "" }, key), "", false},
		"signed out":                  {nil, token(nil, key), "this", false},
		"signed with another key":     {user, token(nil, "another-key-another-key-another-key"), "this", false},
		"of another account":          {user, token(func(c jwt.MapClaims) { c[core.TokenClaimId] = "someoneelse0000" }, key), "this", false},
		"not an auth token":           {user, token(func(c jwt.MapClaims) { c[core.TokenClaimType] = core.TokenTypeFile }, key), "this", false},
	} {
		req := httptest.NewRequest("GET", "/", nil)
		req.Header.Set("Authorization", "Bearer "+tc.token)

		e := &core.RequestEvent{App: app, Auth: tc.auth, Event: router.Event{Request: req}}

		if got := apis.SignedInFreshFor(e, tc.key); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}
