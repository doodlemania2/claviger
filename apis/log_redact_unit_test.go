package apis

import "testing"

func TestRedactURLForLog(t *testing.T) {
	t.Parallel()

	scenarios := []struct{ in, want string }{
		{"/api/health", "/api/health"},
		{"/x?a=1&b=2", "/x?a=1&b=2"},
		{"/oidc/end_session?id_token_hint=eyJ.a.b&post_logout_redirect_uri=https%3A%2F%2Fapp%2Fbye", "/oidc/end_session?id_token_hint=REDACTED&post_logout_redirect_uri=https%3A%2F%2Fapp%2Fbye"},
		{"/x?ID_Token_Hint=abc&Code=1&SAMLResponse=PHN&SAMLRequest=zz", "/x?ID_Token_Hint=REDACTED&Code=REDACTED&SAMLResponse=REDACTED&SAMLRequest=REDACTED"},
		{"/x?token=a&token=b&keep=c", "/x?token=REDACTED&token=REDACTED&keep=c"},
		{"/x?%69d_token_hint=abc&%74oken=a%26b", "/x?%69d_token_hint=REDACTED&%74oken=REDACTED"},
		{"/x?password=a%3Db%23c&state=s&login_hint=a%40b.c&client_secret=s&assertion=a&access_token=a&refresh_token=r&id_token=i", "/x?password=REDACTED&state=REDACTED&login_hint=REDACTED&client_secret=REDACTED&assertion=REDACTED&access_token=REDACTED&refresh_token=REDACTED&id_token=REDACTED"},
		{"/x?password=a&passwordConfirm=a&OldPassword=o&totpCode=123456&otp=9&keep=1", "/x?password=REDACTED&passwordConfirm=REDACTED&OldPassword=REDACTED&totpCode=REDACTED&otp=REDACTED&keep=1"},
		{"/cb#id_token=abc&state=x&other=1", "/cb#id_token=REDACTED&state=REDACTED&other=1"},
		{"/cb?code=1#access_token=abc", "/cb?code=REDACTED#access_token=REDACTED"},
		{"/x?token&tokenx=1&mytoken=2&token=", "/x?token&tokenx=1&mytoken=2&token=REDACTED"},
		{"/x?id_token_hint", "/x?id_token_hint"},
		{"/auth/confirm-password-reset/eyJ.a.b", "/auth/confirm-password-reset/REDACTED"},
		{"/auth/confirm-verification/tok?x=1", "/auth/confirm-verification/REDACTED?x=1"},
		{"/auth/confirm-email-change/tok/", "/auth/confirm-email-change/REDACTED/"},
		{"/auth/confirm-passkey-reset/eyJ.a.b", "/auth/confirm-passkey-reset/REDACTED"},
		{"https://h.example/_/#/auth/confirm-passkey-reset/eyJ.a.b", "https://h.example/_/#/auth/confirm-passkey-reset/REDACTED"},
		{"/orgs/invite/abc123", "/orgs/invite/REDACTED"},
		{"/orgs/invite/", "/orgs/invite/"},
		{"/orgs/settings", "/orgs/settings"},
		{"/auth/confirm-other/tok", "/auth/confirm-other/tok"},
		{"https://h.example/auth/confirm-password-reset/eyJ.a.b", "https://h.example/auth/confirm-password-reset/REDACTED"},
		{"https://h.example/_/#/auth/confirm-password-reset/eyJ.a.b", "https://h.example/_/#/auth/confirm-password-reset/REDACTED"},
		{"/cb?sso_code=c&user_code=ABCD-EFGH&code_verifier=v&device_code=d&keep=1", "/cb?sso_code=REDACTED&user_code=REDACTED&code_verifier=REDACTED&device_code=REDACTED&keep=1"},
	}

	// every hosted account page kind must be covered, so a new kind cannot leak its token
	for kind := range accountPageKinds {
		scenarios = append(scenarios, struct{ in, want string }{"/auth/" + kind + "/sekret?x=1", "/auth/" + kind + "/REDACTED?x=1"})
	}

	for _, s := range scenarios {
		if got := redactURLForLog(s.in); got != s.want {
			t.Errorf("%q:\n got  %q\n want %q", s.in, got, s.want)
		}
	}
}
