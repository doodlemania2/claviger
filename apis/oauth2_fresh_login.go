package apis

import (
	"errors"
	"time"

	"github.com/doodlemania2/claviger/tools/auth"
	"github.com/golang-jwt/jwt/v5"
	"github.com/spf13/cast"
	"golang.org/x/oauth2"
)

// Fork-local: a sign-in at a provider that must be a new one. Without this a
// provider with a live session answers at once, and nobody was asked anything.

// oauth2FreshLoginSkew is how far a provider's clock may be off when it says
// when the person signed in.
const oauth2FreshLoginSkew = time.Minute

var (
	errOAuth2FreshLoginInvalid = errors.New("the id_token is not of this sign-in")
	errOAuth2FreshLoginStale   = errors.New("the provider did not ask for a new sign-in")
)

// oauth2FreshLoginOptions asks the provider for a new sign-in, where it
// documents a way. Only the answer shows whether it did (the person can edit
// the address): see oauth2FreshLogin.
//
//   - Microsoft: prompt=login.
//   - OpenID Connect: prompt=login and max_age=0, which also makes auth_time
//     mandatory in the id_token.
//   - Google has no way to force a sign-in, only the account chooser.
//   - Apple documents none. It shows its own sheet each time.
//   - Plain OAuth2 providers have no common way.
func oauth2FreshLoginOptions(provider string) []oauth2.AuthCodeOption {
	switch {
	case provider == auth.NameMicrosoft:
		return []oauth2.AuthCodeOption{oauth2.SetAuthURLParam("prompt", "login")}
	case oauth2IsOIDC(provider):
		return []oauth2.AuthCodeOption{oauth2.SetAuthURLParam("prompt", "login"), oauth2.SetAuthURLParam("max_age", "0")}
	case provider == auth.NameGoogle:
		return []oauth2.AuthCodeOption{oauth2.SetAuthURLParam("prompt", "select_account")}
	}

	return nil
}

func oauth2IsOIDC(provider string) bool {
	return provider == auth.NameOIDC || provider == auth.NameOIDC+"2" || provider == auth.NameOIDC+"3"
}

// oauth2FreshLogin reports whether the id_token shows a new sign-in, made
// after the browser left for the provider. False without an error means that
// the provider does not say. An auth_time that is too old is
// errOAuth2FreshLoginStale. When there is an id_token it must carry the nonce.
//
// The token came straight from the provider over TLS, so its claims need no
// signature check (OpenID Connect Core 3.1.3.7).
func oauth2FreshLogin(provider string, token *oauth2.Token, nonce string, leftAt time.Time) (bool, error) {
	raw, _ := token.Extra("id_token").(string)
	if raw == "" {
		return false, nil
	}

	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(raw, claims); err != nil {
		return false, errOAuth2FreshLoginInvalid
	}

	if got, _ := claims["nonce"].(string); nonce == "" || !oauth2SameWindowSameHash(oauth2SameWindowHash(nonce), got) {
		return false, errOAuth2FreshLoginInvalid
	}

	at := cast.ToInt64(claims["auth_time"])
	if at <= 0 {
		return false, nil
	}

	if time.Unix(at, 0).Before(leftAt.Add(-oauth2FreshLoginSkew)) {
		return false, errOAuth2FreshLoginStale
	}

	// a provider that was not told to ask is not trusted to say so
	return provider == auth.NameMicrosoft || provider == auth.NameApple || oauth2IsOIDC(provider), nil
}
