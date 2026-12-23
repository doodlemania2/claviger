package oidc

import (
	"net/url"
	"slices"
	"time"

	"github.com/doodlemania2/claviger/apis"
	"github.com/doodlemania2/claviger/core"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

// A client asks for a new sign-in with prompt=login (which the library turns
// into max_age=0) or max_age. Claviger's own sign-ins are always new; one
// through a provider ("Continue with ...") is only as new as the provider's own
// session, so apis asks the provider for a new one and checks the answer
// (apis/oauth2_fresh_demand.go). The demand is read here, from the stored
// request.
//
// The person at the browser can edit the authorize address before it gets here
// and drop the demand. An app sees that in its ID token (amr "fed" without a
// recent provider_auth_time, see docs/oidc.md); a client with requireFreshSignIn
// does not depend on the address at all.

// demandKey names a request in the token of a sign-in that met its demand.
func demandKey(requestID string) string { return hashToken("fresh-sign-in\x00" + requestID) }

// signInDemand is what a pending request asks of the sign-in.
type signInDemand struct {
	key       string
	maxAge    time.Duration
	startedAt time.Time
}

// demandOf returns nil for a request that takes an ordinary sign-in.
func demandOf(req *authRequest) *signInDemand {
	if req.d.MaxAge == nil {
		return nil
	}

	return &signInDemand{
		key: demandKey(req.row.RequestId), maxAge: time.Duration(min(*req.d.MaxAge, 1<<30)) * time.Second,
		startedAt: req.row.Expires.Time().Add(-authRequestLifetime),
	}
}

// deviceDemandOf: the device flow has no prompt, only the client's setting.
func deviceDemandOf(row *deviceRow, client *Client) *signInDemand {
	if !client.RequireFresh {
		return nil
	}

	return &signInDemand{key: demandKey("device\x00" + row.Id), startedAt: row.Expires.Time().Add(-deviceLifetime)}
}

// maxAge is the max_age that counts for the client: its own demand (0) or the
// one of the request.
func (c *Client) maxAge(asked *uint) *uint {
	if c.RequireFresh {
		return new(uint)
	}

	return asked
}

// alwaysFresh adds the client's own demand to what the address asks.
func (c *Client) alwaysFresh(d requestData) requestData {
	if !c.RequireFresh {
		return d
	}

	d.MaxAge = c.maxAge(nil)

	if !slices.Contains(d.Prompt, oidc.PromptLogin) {
		d.Prompt = append(slices.Clone(d.Prompt), oidc.PromptLogin)
	}

	return d
}

// freshDemand is the demand of the request whose sign-in page returnTo is.
func (m *module) freshDemand(returnTo string) *apis.FreshSignInDemand {
	u, err := url.Parse(returnTo)
	if err != nil {
		return nil
	}

	var d *signInDemand

	switch u.Path {
	case mountPath + "/login":
		if req, err := m.store.requestByID(u.Query().Get("authRequestID")); err == nil {
			d = demandOf(req)
		}
	case mountPath + "/device/verify":
		d = m.deviceDemand(u.Query().Get("ref"))
	}

	if d == nil {
		return nil
	}

	return &apis.FreshSignInDemand{Key: d.key, MaxAge: d.maxAge}
}

func (m *module) deviceDemand(ref string) *signInDemand {
	row, err := m.store.deviceByRef(ref)
	if err != nil {
		return nil
	}

	client, err := m.store.findClient(row.ClientId)
	if err != nil {
		return nil
	}

	return deviceDemandOf(row, client)
}

// freshEnough returns the message to refuse with when the sign-in does not
// meet the demand.
func freshEnough(e *core.RequestEvent, d *signInDemand, auth grantAuth) string {
	if d == nil {
		return ""
	}

	// one that happened while this very request waited is always recent enough
	if auth.authTime.Before(d.startedAt.Add(-time.Second)) && time.Since(auth.authTime) > d.maxAge {
		return "oidc.err.signInAgain"
	}

	// a provider vouched for the person: it must have been asked for THIS request
	if auth.provider && !apis.SignedInFreshFor(e, d.key) {
		return "js.oidc.notFresh"
	}

	return ""
}
