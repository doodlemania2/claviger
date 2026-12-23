package apis_test

import (
	"golang.org/x/oauth2"

	"github.com/doodlemania2/claviger/tools/auth"
)

// Fork-local: auth.Providers is one map for all parallel tests. Upstream's
// scenario "store name with Apple provider" of TestRecordAuthWithOAuth2 replaced
// Apple in it for the rest of the run, and every other test that signs in with
// (a fake) Apple then got its person. So Apple is wrapped once, before any test
// runs, and only that scenario's client id gets the mock.

const mockAppleClientId = "123"

type mockableApple struct{ *auth.Apple }

func init() {
	auth.Providers[auth.NameApple] = func() auth.Provider {
		return &mockableApple{auth.NewAppleProvider()}
	}
}

func (p *mockableApple) FetchToken(code string, opts ...oauth2.AuthCodeOption) (*oauth2.Token, error) {
	if p.ClientId() == mockAppleClientId {
		return &oauth2.Token{AccessToken: "abc"}, nil
	}

	return p.Apple.FetchToken(code, opts...)
}

func (p *mockableApple) FetchAuthUser(token *oauth2.Token) (*auth.AuthUser, error) {
	if p.ClientId() == mockAppleClientId {
		return &auth.AuthUser{Id: "test_id"}, nil
	}

	return p.Apple.FetchAuthUser(token)
}
