package oidc

import (
	"net/url"
	"time"

	"github.com/doodlemania2/claviger/apis"
	"github.com/doodlemania2/claviger/core"
)

// A client asks for a new sign-in with prompt=login (which the library turns
// into max_age=0) or max_age. Claviger's own sign-ins are always new; one
// through a provider ("Continue with ...") is only as new as the provider's own
// session, so apis asks the provider for a new one and checks the answer
// (apis/oauth2_fresh_demand.go). The demand is read here, from the stored
// request.

// demandKey names a request in the token of a sign-in that met its demand.
func demandKey(requestID string) string { return hashToken("fresh-sign-in\x00" + requestID) }

// freshDemand is the demand of the request whose sign-in page returnTo is.
func (m *module) freshDemand(returnTo string) *apis.FreshSignInDemand {
	u, err := url.Parse(returnTo)
	if err != nil || u.Path != mountPath+"/login" {
		return nil
	}

	req, err := m.store.requestByID(u.Query().Get("authRequestID"))
	if err != nil || req.d.MaxAge == nil {
		return nil
	}

	return &apis.FreshSignInDemand{
		Key: demandKey(req.row.RequestId), MaxAge: time.Duration(min(*req.d.MaxAge, 1<<30)) * time.Second,
	}
}

// freshEnough returns the message to refuse with when the sign-in does not
// meet what the request demands.
func freshEnough(e *core.RequestEvent, req *authRequest, auth grantAuth) string {
	if req.d.MaxAge == nil {
		return ""
	}

	// one that happened while this very request waited is always recent enough
	startedAt := req.row.Expires.Time().Add(-authRequestLifetime)
	if auth.authTime.Before(startedAt.Add(-time.Second)) && time.Since(auth.authTime) > time.Duration(*req.d.MaxAge)*time.Second {
		return "oidc.err.signInAgain"
	}

	// a provider vouched for the person: it must have been asked for THIS request
	if auth.method == core.MFAMethodOAuth2 && !apis.SignedInFreshFor(e, demandKey(req.row.RequestId)) {
		return "js.oidc.notFresh"
	}

	return ""
}
