package apis_test

import (
	"net/http"
	"regexp"
	"testing"

	"github.com/doodlemania2/claviger/apis"
	"github.com/doodlemania2/claviger/tests"
)

// Fork-local (#189): content-hash versioning of the hosted pages' assets.

func TestAssetHash(t *testing.T) {
	t.Parallel()

	a := apis.AssetHash("console.log(1)")

	if !regexp.MustCompile(`^[0-9a-f]{12}$`).MatchString(a) {
		t.Fatalf("hash %q must be 12 hex characters", a)
	}

	if a != apis.AssetHash("console.log(1)") {
		t.Fatal("the hash must be deterministic")
	}

	if a == apis.AssetHash("console.log(2)") {
		t.Fatal("changing the script must change the hash")
	}
}

func TestAssetCacheControl(t *testing.T) {
	t.Parallel()

	cases := []struct{ requested, current, want string }{
		{"abc", "abc", "public, max-age=31536000, immutable"},
		{"old", "abc", "public, max-age=300"},
		{"", "abc", "public, max-age=300"},
		{"", "", "public, max-age=300"},
	}

	for _, c := range cases {
		if got := apis.AssetCacheControl(c.requested, c.current); got != c.want {
			t.Fatalf("(%q, %q): %q, want %q", c.requested, c.current, got, c.want)
		}
	}
}

func TestAccountPageAssetsAreVersioned(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	user, err := app.FindAuthRecordByEmail("users", "test@example.com")
	if err != nil {
		t.Fatal(err)
	}

	token, _ := user.NewVerificationToken()

	(&tests.ApiScenario{
		Name:   "page references versioned assets",
		Method: http.MethodGet, URL: "/auth/confirm-verification/" + token,
		ExpectedStatus: 200,
		ExpectedContent: []string{
			`/api/account-pages.js?v=` + apis.AccountPagesJSHash() + `"`,
			`/api/account-pages.css?v=`,
		},
		ExpectedEvents: map[string]int{"*": 0},
	}).Test(t)

	cases := map[string]string{
		"/api/account-pages.js?v=" + apis.AccountPagesJSHash(): "public, max-age=31536000, immutable",
		"/api/account-pages.js?v=stale":                        "public, max-age=300",
		"/api/account-pages.js":                                "public, max-age=300",
	}

	for url, want := range cases {
		(&tests.ApiScenario{
			Name:   url,
			Method: http.MethodGet, URL: url,
			ExpectedStatus: 200, ExpectedContent: []string{" "}, ExpectedEvents: map[string]int{"*": 0},
			AfterTestFunc: func(t testing.TB, _ *tests.TestApp, res *http.Response) {
				if got := res.Header.Get("Cache-Control"); got != want {
					t.Fatalf("%s: Cache-Control %q, want %q", url, got, want)
				}
			},
		}).Test(t)
	}
}
