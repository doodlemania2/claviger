package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Fork-local: revoking what a provider issued, when an account is erased.

// TokenRevoker is a provider that can end the connection between the person
// and this app, given a token of that person. Only Apple implements it: Apple
// expects an app that deletes an account to do so (TN3194).
type TokenRevoker interface {
	// RevokeToken revokes the token. hint is "refresh_token" or
	// "access_token". An error is a *RevokeError and never holds the token.
	RevokeToken(ctx context.Context, token, hint string) error
}

// RevokeError is a revocation the provider did not accept. It is safe to log.
type RevokeError struct {
	// Status is the HTTP status, 0 when there was no answer.
	Status int

	// Code is the provider's error word ("invalid_client"), "unreachable", or
	// empty when the answer had none that is safe to repeat.
	Code string
}

func (e *RevokeError) Error() string {
	return fmt.Sprintf("the provider did not revoke the token (status %d, code %q)", e.Status, e.Code)
}

const appleRevokeTimeout = 10 * time.Second

var (
	_ TokenRevoker = (*Apple)(nil)

	// an OAuth error word, and nothing that could be a token
	revokeErrorCode = regexp.MustCompile(`^[a-z_]{1,40}$`)
)

// RevokeToken implements [TokenRevoker].
//
// API reference: https://developer.apple.com/documentation/signinwithapplerestapi/revoke-tokens
func (p *Apple) RevokeToken(ctx context.Context, token, hint string) error {
	ctx, cancel := context.WithTimeout(ctx, appleRevokeTimeout)
	defer cancel()

	form := url.Values{
		"client_id":       {p.ClientId()},
		"client_secret":   {p.ClientSecret()},
		"token":           {token},
		"token_type_hint": {hint},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.revokeURL(), strings.NewReader(form.Encode()))
	if err != nil {
		return &RevokeError{Code: "invalid_url"}
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	// a redirect would carry the token to another address
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	res, err := client.Do(req)
	if err != nil {
		return &RevokeError{Code: "unreachable"}
	}
	defer res.Body.Close()

	if res.StatusCode == http.StatusOK {
		return nil // also Apple's answer for a token that was already invalid
	}

	out := &RevokeError{Status: res.StatusCode}

	body := struct {
		Error string `json:"error"`
	}{}
	if raw, err := io.ReadAll(io.LimitReader(res.Body, 4<<10)); err == nil && json.Unmarshal(raw, &body) == nil &&
		revokeErrorCode.MatchString(body.Error) {
		out.Code = body.Error
	}

	return out
}

// revokeURL is next to the token endpoint, so a custom token URL moves both.
func (p *Apple) revokeURL() string {
	if base, ok := strings.CutSuffix(p.TokenURL(), "/token"); ok {
		return base + "/revoke"
	}

	return "https://appleid.apple.com/auth/revoke"
}
