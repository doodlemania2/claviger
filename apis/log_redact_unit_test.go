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
		{"/cb#id_token=abc&state=x&other=1", "/cb#id_token=REDACTED&state=REDACTED&other=1"},
		{"/cb?code=1#access_token=abc", "/cb?code=REDACTED#access_token=REDACTED"},
		{"/x?token&tokenx=1&mytoken=2&token=", "/x?token&tokenx=1&mytoken=2&token=REDACTED"},
		{"/x?id_token_hint", "/x?id_token_hint"},
	}

	for _, s := range scenarios {
		if got := redactURLForLog(s.in); got != s.want {
			t.Errorf("%q:\n got  %q\n want %q", s.in, got, s.want)
		}
	}
}
