package apis

import (
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/oauth2"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/auth"
)

// The decisions about a sign-in that was demanded anew, on their own.

func bareApp(t *testing.T) core.App {
	t.Helper()

	return core.NewBaseApp(core.BaseAppConfig{DataDir: t.TempDir()})
}

func TestFreshSignInVerdict(t *testing.T) {
	t.Parallel()

	app := bareApp(t)

	for name, tc := range map[string]struct {
		provider            string
		said, stale, strict bool
		refused             bool
	}{
		"said and new":                         {provider: "github", said: true, strict: true},
		"Microsoft, old session":               {provider: "microsoft", said: true, stale: true, refused: true},
		"OpenID Connect, old session":          {provider: "oidc2", said: true, stale: true, refused: true},
		"Google, old session":                  {provider: "google", said: true, stale: true},
		"Google, old session, strict":          {provider: "google", said: true, stale: true, strict: true, refused: true},
		"does not say":                         {provider: "microsoft"},
		"does not say, strict":                 {provider: "microsoft", strict: true, refused: true},
		"stale but silent flag, not strict":    {provider: "apple", stale: true},
		"plain OAuth2 says nothing, is strict": {provider: "github", strict: true, refused: true},
	} {
		if err := freshSignInVerdict(app, tc.provider, tc.said, tc.stale, tc.strict); (err != nil) != tc.refused {
			t.Errorf("%s: %v, want refused %v", name, err, tc.refused)
		}
	}
}

// The answer of an attempt is judged once, for the provider that was asked, and
// only while the attempt lasts. Only a passing one marks the sign-in.
func TestCheckOAuth2FreshBindsTheAnswerToTheAttempt(t *testing.T) {
	t.Parallel()

	provider, err := auth.NewProviderByName(auth.NameOIDC)
	if err != nil {
		t.Fatal(err)
	}

	left := time.Now()

	idToken := func(claims jwt.MapClaims) *oauth2.Token {
		raw, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte("k"))
		if err != nil {
			t.Fatal(err)
		}

		return (&oauth2.Token{}).WithExtra(map[string]any{"id_token": raw})
	}

	fresh := jwt.MapClaims{"nonce": "n1", "auth_time": left.Unix()}

	for name, tc := range map[string]struct {
		claims   jwt.MapClaims
		provider string
		expired  bool
		refused  bool
		marked   bool
	}{
		"new sign-in":                  {claims: fresh, provider: auth.NameOIDC, marked: true},
		"another provider":             {claims: fresh, provider: auth.NameGoogle, refused: true},
		"the attempt is over":          {claims: fresh, provider: auth.NameOIDC, expired: true, refused: true},
		"old session":                  {claims: jwt.MapClaims{"nonce": "n1", "auth_time": left.Add(-time.Hour).Unix()}, provider: auth.NameOIDC, refused: true},
		"the nonce of another attempt": {claims: jwt.MapClaims{"nonce": "other", "auth_time": left.Unix()}, provider: auth.NameOIDC, refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			app := bareApp(t)
			f := &oauth2SameWindowFlow{code: "code", fresh: &oauth2FreshAttempt{
				demand: FreshSignInDemand{Key: "request-key"}, provider: auth.NameOIDC, nonce: "n1", leftAt: left,
			}}
			expectOAuth2Fresh(app, f)

			if tc.expired {
				f.fresh.expires = time.Now().Add(-time.Second)
			}

			e := &core.RequestEvent{App: app}
			err := checkOAuth2Fresh(e, &recordOAuth2LoginForm{Code: "code", Provider: tc.provider}, provider, idToken(tc.claims))

			if (err != nil) != tc.refused {
				t.Fatalf("%v, want refused %v", err, tc.refused)
			}

			claims, _ := e.Get(requestEventKeySessionClaims).(map[string]any)
			if (claims[freshSignInClaim] == "request-key") != tc.marked {
				t.Errorf("marked: %v", claims)
			}

			if takeOAuth2Fresh(app, "code") != nil {
				t.Error("the attempt can be used again")
			}
		})
	}
}

// A code of no attempt is an ordinary sign-in: it is never marked.
func TestCheckOAuth2FreshOfAnUnknownCodeMarksNothing(t *testing.T) {
	t.Parallel()

	provider, err := auth.NewProviderByName(auth.NameOIDC)
	if err != nil {
		t.Fatal(err)
	}

	e := &core.RequestEvent{App: bareApp(t)}

	if err := checkOAuth2Fresh(e, &recordOAuth2LoginForm{Code: "nobody", Provider: auth.NameOIDC}, provider, &oauth2.Token{}); err != nil {
		t.Fatal(err)
	}

	if e.Get(requestEventKeySessionClaims) != nil {
		t.Error("an unchecked sign-in was marked fresh")
	}
}

func TestDemandedSignInThatCannotBeAskedForIsNotStarted(t *testing.T) {
	t.Parallel()

	app := bareApp(t)
	SetFreshSignInResolver(app, func(string) *FreshSignInDemand { return &FreshSignInDemand{Key: "k", MaxAge: -time.Hour} })

	if d := freshSignInDemand(app, "/x"); d.MaxAge != 0 {
		t.Errorf("a negative max age: %v", d.MaxAge)
	}

	col := core.NewAuthCollection("people")
	f := &oauth2SameWindowFlow{provider: auth.NameOIDC, created: time.Now(), returnTo: "/x"}

	url, ok := oauth2SameWindowLeave(&core.RequestEvent{App: app}, col, "state", f)
	if ok || url != "" {
		t.Errorf("left for a provider that is not configured: %v %q", ok, url)
	}
}
