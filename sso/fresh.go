package sso

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"github.com/crewjam/saml"
	"github.com/doodlemania2/claviger/core"
)

// A demanded new sign-in: the page that started the flow belongs to a request
// that does not accept a session the identity provider already had. This
// package carries the demand (StartInput.FreshParams, CallbackInput.CheckFresh)
// and knows how each protocol asks and answers; the caller decides.

// completeFresh verifies the provider's answer and, when the caller checks it, that
// the sign-in is new enough. The proof goes on the flow's second row.
func completeFresh(ctx context.Context, p Provider, c *Connection, row *core.Record, in CallbackInput) (*Identity, string, error) {
	id, err := p.Complete(ctx, c, CompleteInput{
		CallbackURL: in.CallbackURL, Nonce: row.GetString("nonce"), CodeVerifier: row.GetString("verifier"),
		Method: in.Method, Query: in.Query, Form: in.Form,
	})
	if err != nil || in.CheckFresh == nil {
		return id, "", err
	}

	leftAt := row.GetDateTime("expires").Time().Add(-FlowLifetime)

	proof, ok := in.CheckFresh(row.GetString("returnTo"), c, leftAt, id.AuthTime)
	if !ok {
		return nil, "", newErr(http.StatusUnauthorized, "not_fresh", "The identity provider did not ask for a new sign-in.")
	}

	return id, proof, nil
}

// addFreshParams adds what asks an OpenID Connect provider for a new sign-in.
func addFreshParams(q url.Values, c *Connection, in BeginInput) {
	if in.FreshParams == nil {
		return
	}

	for k, v := range in.FreshParams(c.Issuer) {
		q[k] = v
	}
}

// stampRequest ties an AuthnRequest to its flow and, in the SAML way, asks for
// a new sign-in when one is demanded.
func stampRequest(req *saml.AuthnRequest, in BeginInput) {
	req.ID = requestID(in.Nonce)

	if in.FreshParams != nil {
		force := true
		req.ForceAuthn = &force
	}
}

// assertionAuthTime is when the person signed in, as a verified assertion says.
func assertionAuthTime(a *saml.Assertion) time.Time {
	var at time.Time

	for _, st := range a.AuthnStatements {
		if st.AuthnInstant.After(at) {
			at = st.AuthnInstant
		}
	}

	return at
}

func numericTime(v any) (time.Time, bool) {
	f, ok := v.(float64)
	if !ok {
		return time.Time{}, false
	}

	return time.Unix(int64(f), 0), true
}
