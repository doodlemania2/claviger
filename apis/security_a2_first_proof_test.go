package apis_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/auth"
	"github.com/doodlemania2/claviger/tools/security"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/oauth2"
)

// Security audit 2, A2-12: the first proof of an address or a number by somebody
// who is not signed in takes the account over only when it has no other proved
// identifier. Otherwise the newly proved value comes off, or the proof is
// refused, and the account keeps everything.

// a2ConfirmPhone sends a code to the number of r and redeems it with a session
// of r that signed in with method.
func a2ConfirmPhone(env *smsEnv, r *core.Record, method string) (int, map[string]any) {
	env.t.Helper()

	expires := time.Now().Add(time.Hour)
	sid, err := core.CreateSession(env.app, r, method, "", "", expires)
	if err != nil {
		env.t.Fatal(err)
	}
	token, err := security.NewJWT(jwt.MapClaims{
		core.TokenClaimType:         core.TokenTypeAuth,
		core.TokenClaimId:           r.Id,
		core.TokenClaimCollectionId: r.Collection().Id,
		core.TokenClaimRefreshable:  true,
		core.TokenClaimSessionId:    sid,
	}, r.TokenKey()+r.Collection().AuthToken.Secret, time.Until(expires))
	if err != nil {
		env.t.Fatal(err)
	}

	sent := len(env.fake.messages())
	_, body := env.request(r.GetString("phone"))
	_, code := env.waitText(sent + 1)

	return env.do(http.MethodPost, "/api/collections/bidders/auth-with-sms-otp",
		map[string]any{"otpId": body["otpId"], "code": code}, token)
}

type a2Proof func(t *testing.T, env *smsEnv, r *core.Record) int

func a2Proofs() map[string]a2Proof {
	return map[string]a2Proof{
		"email code": func(_ *testing.T, env *smsEnv, r *core.Record) int {
			status, _ := a2EmailOTP(env, r)
			return status
		},
		"password reset": func(t *testing.T, env *smsEnv, r *core.Record) int {
			token, err := r.NewPasswordResetToken()
			if err != nil {
				t.Fatal(err)
			}
			status, _ := env.do(http.MethodPost, "/api/collections/bidders/confirm-password-reset", map[string]any{
				"token": token, "password": "brandnewpass1", "passwordConfirm": "brandnewpass1",
			}, "")
			return status
		},
		"passkey reset": func(t *testing.T, env *smsEnv, r *core.Record) int {
			token, err := r.NewPasskeyResetToken()
			if err != nil {
				t.Fatal(err)
			}
			_, begin := env.do(http.MethodPost, "/api/collections/bidders/confirm-passkey-reset/begin", map[string]any{"token": token}, "")
			finish := newSoftAuthenticator(t, "example.com").attestation(t, challengeFrom(t, begin), ceremonyAppURL)
			finish["token"], finish["sessionToken"], finish["name"] = token, sessionTokenFrom(t, begin), "owner"
			status, _ := env.do(http.MethodPost, "/api/collections/bidders/confirm-passkey-reset/finish", finish, "")
			return status
		},
		"OAuth2": func(_ *testing.T, env *smsEnv, _ *core.Record) int {
			status, _ := env.do(http.MethodPost, "/api/collections/bidders/auth-with-oauth2",
				map[string]any{"provider": "test_a2_matrix", "code": "123", "redirectURL": "https://example.com"}, "")
			return status
		},
		"text message": func(_ *testing.T, env *smsEnv, r *core.Record) int {
			sent := len(env.fake.messages())
			_, body := env.request(r.GetString("phone"))
			_, code := env.waitText(sent + 1)
			status, _ := env.verify(body["otpId"].(string), code)
			return status
		},
	}
}

func TestA2FirstProofMatrix(t *testing.T) {
	auth.Providers["test_a2_matrix"] = func() auth.Provider {
		return &oauth2MockProvider{
			AuthUser: &auth.AuthUser{Id: "owner_matrix", Email: a2VictimEmail},
			Token:    &oauth2.Token{AccessToken: "abc"},
		}
	}

	for name, prove := range a2Proofs() {
		byPhone := name == "text message"

		for state, otherProved := range map[string]bool{"nothing else proved": false, "other identifier proved": true} {
			t.Run(name+"/"+state, func(t *testing.T) {
				t.Parallel()

				env, r := newA2SquattedBidder(t, otherProved && !byPhone)
				a2MatrixSetup(t, env, r, otherProved && byPhone)
				before := env.a2Attached(r)

				status := prove(t, env, r)

				// with OAuth2 the person goes on to an account of their own
				if ok := status/100 == 2; ok != (!otherProved || name == "OAuth2") {
					t.Errorf("status %d", status)
				}

				fresh, err := env.app.FindRecordById(env.col, r.Id)
				if err != nil {
					t.Fatal(err)
				}

				if otherProved {
					if !fresh.ValidatePassword("1234567890") || env.a2Attached(r) != before {
						t.Errorf("the owner lost something: %v, had %v", env.a2Attached(r), before)
					}
					if released := fresh.Email() == ""; released == byPhone {
						t.Errorf("email %q", fresh.Email())
					}
					if released := fresh.GetString("phone") == ""; released != byPhone {
						t.Errorf("phone %q", fresh.GetString("phone"))
					}

					return
				}

				if fresh.ValidatePassword("1234567890") || env.a2Attached(r).keys != 0 || env.a2Attached(r).squatterLinks != 0 {
					t.Errorf("the pre-registerer kept something: %v", env.a2Attached(r))
				}
			})
		}
	}
}

func a2MatrixSetup(t *testing.T, env *smsEnv, r *core.Record, verifiedEmail bool) {
	t.Helper()

	open := ""
	env.col.CreateRule = &open
	env.col.WebAuthn.Enabled = true
	env.col.OAuth2.Enabled = true
	env.col.OAuth2.Providers = []core.OAuth2ProviderConfig{{Name: "test_a2_matrix", ClientId: "123", ClientSecret: "456"}}
	if err := env.app.Save(env.col); err != nil {
		t.Fatal(err)
	}

	if verifiedEmail {
		r.SetVerified(true)
		if err := env.app.Save(r); err != nil {
			t.Fatal(err)
		}
	}

	link := core.NewExternalAuth(env.app)
	link.SetCollectionRef(env.col.Id)
	link.SetRecordRef(r.Id)
	link.SetProvider("microsoft")
	link.SetProviderId("squatter")
	if err := env.app.Save(link); err != nil {
		t.Fatal(err)
	}

	mintAPIKey(t, env.app, r)
}

type a2AttachedRows struct{ keys, squatterLinks int }

func (env *smsEnv) a2Attached(r *core.Record) a2AttachedRows {
	env.t.Helper()

	links, err := env.app.FindAllExternalAuthsByRecord(r)
	if err != nil {
		env.t.Fatal(err)
	}

	out := a2AttachedRows{keys: env.countRows(core.CollectionNameAPIKeys, r.Id)}
	for _, l := range links {
		if l.ProviderId() == "squatter" {
			out.squatterLinks++
		}
	}

	return out
}

// A required address cannot come off: the proof is refused, nothing changes.
func TestA2FirstProofOfARequiredEmailIsRefused(t *testing.T) {
	t.Parallel()

	env, r := newA2SquattedBidder(t, true)
	env.col.Fields.GetByName(core.FieldNameEmail).(*core.EmailField).Required = true
	if err := env.app.Save(env.col); err != nil {
		t.Fatal(err)
	}

	if status, body := a2EmailOTP(env, r); status != http.StatusBadRequest || body["token"] != nil {
		t.Fatalf("%d %v", status, body)
	}

	fresh, _ := env.app.FindRecordById(env.col, r.Id)
	if fresh.Email() != a2VictimEmail || fresh.Verified() || !fresh.ValidatePassword("1234567890") {
		t.Fatal("a refused proof changed the account")
	}
}

// Confirming a number adds a way to sign in: an old (maybe stolen) session is
// not enough.
func TestA2ConfirmingANumberNeedsAFreshSignIn(t *testing.T) {
	t.Parallel()

	env, r := newA2SquattedBidder(t, false)
	r.SetVerified(true)
	if err := env.app.Save(r); err != nil {
		t.Fatal(err)
	}

	// a refreshed session says nothing about when the person signed in
	if status, body := a2ConfirmPhone(env, r, core.SessionAuthMethodRefresh); status != http.StatusForbidden {
		t.Fatalf("stale session: %d %v", status, body)
	}
	if status, body := a2ConfirmPhone(env, r, core.MFAMethodPassword); status != http.StatusOK {
		t.Fatalf("fresh session: %d %v", status, body)
	}

	fresh, _ := env.app.FindRecordById(env.col, r.Id)
	if !fresh.GetBool("phoneVerified") || !fresh.Verified() || !fresh.ValidatePassword("1234567890") {
		t.Fatal("confirming the number changed more than its flag")
	}
}
