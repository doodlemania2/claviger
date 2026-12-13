package apis_test

import (
	"net/http"
	"testing"
)

// TestWebAuthnRegisterFinishPRFOutput pins what register-finish accepts of the
// PRF client extension output (#86): only prf.enabled. Results are key material
// and any other unsolicited output is refused by the library.
func TestWebAuthnRegisterFinishPRFOutput(t *testing.T) {
	scenarios := []struct {
		name       string
		extensions map[string]any
		wantStatus int
	}{
		{"prf enabled is accepted", map[string]any{"prf": map[string]any{"enabled": true}}, http.StatusCreated},
		{"another unsolicited output is refused", map[string]any{"credProps": map[string]any{"rk": true}}, http.StatusBadRequest},
		{
			"prf results are refused",
			map[string]any{"prf": map[string]any{"enabled": true, "results": map[string]any{"first": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"}}},
			http.StatusBadRequest,
		},
	}

	for _, s := range scenarios {
		t.Run(s.name, func(t *testing.T) {
			env := newCeremonyEnv(t)

			auth := newSoftAuthenticator(t, ceremonyRPID)

			status, body := env.do(http.MethodPost, "/api/collections/users/auth-with-webauthn/register-begin", map[string]any{"password": totpPassword}, ceremonyUserToken)
			if status != http.StatusOK {
				t.Fatalf("register-begin: expected 200, got %d (%v)", status, body)
			}

			payload := auth.attestation(t, challengeFrom(t, body), ceremonyAppURL)
			payload["sessionToken"] = sessionTokenFrom(t, body)
			payload["name"] = "prf"
			payload["clientExtensionResults"] = s.extensions

			status, body = env.do(http.MethodPost, "/api/collections/users/auth-with-webauthn/register-finish", payload, ceremonyUserToken)
			if status != s.wantStatus {
				t.Fatalf("register-finish: expected %d, got %d (%v)", s.wantStatus, status, body)
			}
		})
	}
}
