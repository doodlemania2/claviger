package apis_test

import (
	"net/http"
	"strconv"
	"strings"
	"testing"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/auth"
	"github.com/doodlemania2/claviger/tools/types"
	"golang.org/x/oauth2"
)

const a2Org = "a2ownerorg00000"

func a2SaveRow(t testing.TB, app core.App, collection string, data map[string]any) {
	t.Helper()

	col, err := app.FindCollectionByNameOrId(collection)
	if err != nil {
		t.Fatal(err)
	}

	r := core.NewRecord(col)
	r.Load(data)
	if err := app.SaveNoValidate(r); err != nil {
		t.Fatal(err)
	}
}

// a2OAuth2Env is the users collection with one fake provider, and the fixture
// account in the state of a long-standing owner.
type a2OAuth2Env struct {
	*ceremonyEnv

	t        *testing.T
	provider string
	profile  *auth.AuthUser
	userId   string
	key      string
	seeds    int
}

func newA2OAuth2Env(t *testing.T, provider, email string, verified bool) *a2OAuth2Env {
	t.Helper()

	env := &a2OAuth2Env{ceremonyEnv: newCeremonyEnv(t), t: t, provider: provider, userId: ceremonyUserID}
	env.profile = &auth.AuthUser{Id: "owner_id"}
	auth.Providers[provider] = func() auth.Provider {
		profile := *env.profile

		return &oauth2MockProvider{AuthUser: &profile, Token: &oauth2.Token{AccessToken: "abc"}}
	}

	col, _ := env.app.FindCollectionByNameOrId("users")
	col.MFA.Enabled = false
	col.CreateRule = types.Pointer("")
	col.OAuth2.Enabled = true
	col.OAuth2.Providers = []core.OAuth2ProviderConfig{{Name: provider, ClientId: "123", ClientSecret: "456"}}
	if err := env.app.Save(col); err != nil {
		t.Fatal(err)
	}

	user := env.user()
	links, _ := env.app.FindAllExternalAuthsByRecord(user)
	for _, l := range links {
		if err := env.app.Delete(l); err != nil {
			t.Fatal(err)
		}
	}

	user.SetEmail(email)
	user.SetVerified(verified)
	if err := env.app.Save(user); err != nil {
		t.Fatal(err)
	}

	a2SaveRow(t, env.app, core.CollectionNameOrgs, map[string]any{"id": a2Org, "name": "Owner Org", "slug": "owner-org"})
	env.seed()

	return env
}

func (env *a2OAuth2Env) user() *core.Record {
	env.t.Helper()

	user, err := env.app.FindRecordById("users", env.userId)
	if err != nil {
		env.t.Fatal(err)
	}

	return user
}

func (env *a2OAuth2Env) memberships() int64 {
	n, _ := env.app.CountRecords(core.CollectionNameOrgMembers, dbx.HashExp{"user": env.userId})

	return n
}

// seed gives the account whatever an owner has and it currently lacks.
func (env *a2OAuth2Env) seed() {
	env.t.Helper()
	env.seeds++

	user := env.user()
	if !user.ValidatePassword("ownerpass1") {
		user.SetPassword("ownerpass1")
		if err := env.app.Save(user); err != nil {
			env.t.Fatal(err)
		}
	}

	if passkeyCount(env.t, env.app, user) == 0 {
		seedPasskey(env.t, env.app, user, "owner-cred-"+strconv.Itoa(env.seeds))
	}
	if on, _ := core.HasActiveTOTP(env.app, user); !on {
		seedTOTP(env.t, env.app, user)
	}
	if env.memberships() == 0 {
		a2SaveRow(env.t, env.app, core.CollectionNameOrgMembers, map[string]any{"org": a2Org, "user": user.Id, "role": "member", "status": "active"})
	}

	env.key = mintAPIKey(env.t, env.app, user)
}

func (env *a2OAuth2Env) lost() string {
	env.t.Helper()

	var lost []string
	user := env.user()

	if !user.ValidatePassword("ownerpass1") {
		lost = append(lost, "password")
	}
	if passkeyCount(env.t, env.app, user) == 0 {
		lost = append(lost, "passkeys")
	}
	if on, _ := core.HasActiveTOTP(env.app, user); !on {
		lost = append(lost, "TOTP")
	}
	if _, _, err := core.AuthenticateAPIKey(env.app, env.key); err != nil {
		lost = append(lost, "API keys")
	}
	if env.memberships() == 0 {
		lost = append(lost, "memberships")
	}

	return strings.Join(lost, ", ")
}

// signIn runs the provider sign-in, signed in to the account or signed out.
func (env *a2OAuth2Env) signIn(signedIn bool, createData map[string]any) {
	env.t.Helper()

	token := ""
	if signedIn {
		var err error
		if token, err = env.user().NewAuthToken(); err != nil {
			env.t.Fatal(err)
		}
	}

	// 401: the TOTP is asked for next; what the sign-in changes is done by then
	status, body := env.do(http.MethodPost, "/api/collections/users/auth-with-oauth2",
		map[string]any{"provider": env.provider, "code": "123", "redirectURL": "https://example.com", "createData": createData}, token)
	if status != http.StatusOK && status != http.StatusUnauthorized {
		env.t.Fatalf("provider sign-in: %d %v", status, body)
	}

	link, err := env.app.FindFirstExternalAuthByExpr(dbx.HashExp{"provider": env.provider, "providerId": "owner_id"})
	if err != nil {
		env.t.Fatalf("the sign-in left no link: %v", err)
	}
	env.userId = link.RecordRef()
}

// Security audit 2, A2-11: a signed-out provider sign-in through a link the
// account already has must not reset the account again and again. It did as long
// as the provider's address was not the account's, because the account then
// stayed unverified.
func TestA2OAuth2SignInDoesNotResetTheOwnerRepeatedly(t *testing.T) {
	const typed, relay = "typed@example.com", "relay@privaterelay.appleid.com"

	for i, tc := range []struct {
		name, email string
		verified    bool
		// link connects the provider; it reports whether that reset the account
		link       func(env *a2OAuth2Env)
		firstWipes bool
		verifiedAt bool // after everything
	}{
		{"1 connected while signed in, other address", typed, false, func(env *a2OAuth2Env) {
			env.profile.Email = relay
			env.signIn(true, nil)
		}, false, false},
		{"2 connected while signed in, no address", typed, false, func(env *a2OAuth2Env) {
			env.signIn(true, nil)
		}, false, false},
		{"3 signed-out first sign-in, same address", typed, false, func(env *a2OAuth2Env) {
			env.profile.Email = typed
			env.signIn(false, nil)
		}, true, true},
		{"3b the same, other letter case", typed, false, func(env *a2OAuth2Env) {
			env.profile.Email = "Typed@Example.com"
			env.signIn(false, nil)
		}, true, true},
		{"4 account without an address", "", false, func(env *a2OAuth2Env) {
			env.profile.Email = relay
			env.signIn(true, nil)
		}, false, true},
		{"5 created by the provider, relay address", typed, true, func(env *a2OAuth2Env) {
			env.profile.Email = relay
			env.signIn(false, nil)
			env.seed()
		}, false, true},
		{"5b created by the provider, address typed in the app", typed, true, func(env *a2OAuth2Env) {
			env.profile.Email = relay
			env.signIn(false, map[string]any{"email": "other@example.com"})
			env.seed()
		}, false, false},
		{"6 address changed by a manage key, connected again", typed, true, func(env *a2OAuth2Env) {
			env.profile.Email = typed
			env.signIn(true, nil)

			root, err := env.app.FindAuthRecordByEmail(core.CollectionNameSuperusers, "test@example.com")
			if err != nil {
				env.t.Fatal(err)
			}
			key := mintAPIKey(env.t, env.app, root)
			row, err := env.app.FindFirstRecordByFilter(core.CollectionNameAPIKeys, "recordRef = {:id}", dbx.Params{"id": root.Id})
			if err != nil {
				env.t.Fatal(err)
			}
			row.Set("scopes", []string{"manage:users"})
			if err := env.app.Save(row); err != nil {
				env.t.Fatal(err)
			}

			if status, body := env.do(http.MethodPatch, "/api/collections/users/records/"+env.userId,
				map[string]any{"email": "changed@example.com"}, key); status != http.StatusOK && status != http.StatusNoContent {
				env.t.Fatalf("manage key: %d %v", status, body)
			}
			env.t.Logf("after the change: verified %v, lost [%s]", env.user().Verified(), env.lost())

			env.signIn(true, nil)
			env.seed()
		}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newA2OAuth2Env(t, "test_a2_linked_"+strconv.Itoa(i), tc.email, tc.verified)

			tc.link(env)
			lost := env.lost()
			t.Logf("connected: verified %v, lost [%s]", env.user().Verified(), lost)
			// (verifying the account rotates its token key, which revokes its API
			// keys once; that is no reset)
			if strings.Contains(lost, "password") != tc.firstWipes {
				t.Errorf("connecting lost [%s], want a reset: %v", lost, tc.firstWipes)
			}

			for n := 1; n <= 2; n++ {
				env.seed()
				env.signIn(false, nil)

				lost := env.lost()
				t.Logf("later sign-in %d: verified %v, lost [%s]", n, env.user().Verified(), lost)
				if lost != "" {
					t.Errorf("later sign-in %d lost [%s]", n, lost)
				}
			}

			if got := env.user().Verified(); got != tc.verifiedAt {
				t.Errorf("verified = %v, want %v", got, tc.verifiedAt)
			}
			if links, _ := env.app.FindAllExternalAuthsByRecord(env.user()); len(links) != 1 {
				t.Errorf("links = %d, want 1", len(links))
			}
		})
	}
}
