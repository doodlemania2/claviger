package apis_test

import (
	"net/http"
	"testing"

	"github.com/doodlemania2/claviger/core"
)

// Security audit 2, A2-2: with MFA on, the email-code takeover of an unverified
// account must still end the pre-registerer's sessions (every takeover
// refreshes the token key, see core.RequireUnchangedOwner).
func TestA2OTPTakeoverWithMFAEndsThePreRegisterersSession(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, rule   string
		keepPassword bool
	}{
		{"MFA for everyone", "", true},
		{"MFA rule that exempts the account", "name = 'nobody'", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newCeremonyEnv(t)

			user, err := env.app.FindAuthRecordByEmail("users", ceremonyIdentity)
			if err != nil {
				t.Fatal(err)
			}
			user.SetVerified(false)
			user.SetPassword("squatterpass1")
			if err := env.app.Save(user); err != nil {
				t.Fatal(err)
			}

			// a password sign-up has no linked identities; dropping the fixture's
			// would rotate the token key and hide the finding
			links, err := env.app.FindAllExternalAuthsByRecord(user)
			if err != nil {
				t.Fatal(err)
			}
			for _, ea := range links {
				if err := env.app.Delete(ea); err != nil {
					t.Fatal(err)
				}
			}

			col := user.Collection()
			col.MFA = core.MFAConfig{Enabled: true, Duration: 600, Rule: tc.rule}
			if err := env.app.Save(col); err != nil {
				t.Fatal(err)
			}

			// the pre-registerer's session, from before the owner showed up
			token, err := user.NewAuthToken()
			if err != nil {
				t.Fatal(err)
			}

			otp := core.NewOTP(env.app)
			otp.SetCollectionRef(col.Id)
			otp.SetRecordRef(user.Id)
			otp.SetPassword("12345678")
			otp.SetSentTo(user.Email())
			if err := env.app.Save(otp); err != nil {
				t.Fatal(err)
			}
			if status, body := env.do(http.MethodPost, "/api/collections/users/auth-with-otp",
				map[string]any{"otpId": otp.Id, "password": "12345678"}, ""); status != http.StatusOK && status != http.StatusUnauthorized {
				t.Fatalf("owner: %d %v", status, body)
			}

			fresh, _ := env.app.FindRecordById(col, user.Id)
			if !fresh.Verified() {
				t.Fatal("setup: the code did not verify the account")
			}

			// the pre-registerer plants a second factor after the clean-up
			if status, body := env.do(http.MethodPost, "/api/collections/users/totp/begin",
				map[string]any{"password": "squatterpass1"}, token); status == http.StatusOK {
				t.Errorf("the pre-registerer's old session still enrolls a second factor: %v", body)
			}

			if got := fresh.ValidatePassword("squatterpass1"); got != tc.keepPassword {
				t.Errorf("the pre-registerer's password is valid = %v, want %v", got, tc.keepPassword)
			}
		})
	}
}
