package oidc

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/core"
	"github.com/zitadel/oidc/v3/pkg/op"
)

// TerminateSessionFromRequest implements op.CanTerminateSessionFromRequest
// (RP-initiated logout). The id_token_hint was already verified by the library;
// its sid names the Claviger session to revoke. The single sign-on session of
// the browser (its cookie travels with the request) ends too, together with the
// Claviger session it is bound to.
func (s *Store) TerminateSessionFromRequest(ctx context.Context, req *op.EndSessionRequest) (string, error) {
	hinted := req.IDTokenHintClaims != nil && req.UserID != ""

	hintSid := ""
	if hinted {
		hintSid = req.IDTokenHintClaims.SessionID
	}

	ask, err := s.endBrowserSessions(ctx, req, hinted, hintSid)
	if err != nil {
		return "", err
	}

	if !hinted {
		// nothing identifies the session: only the redirect is honoured
		return req.RedirectURI, nil
	}

	if hintSid != "" {
		// the id_token_hint names one account: that one signs out, the browser's
		// other accounts stay
		if err := s.endSession(ctx, hintSid, req.UserID, "signed out by "+req.ClientID, req.ClientID); err != nil {
			return "", err
		}
	} else {
		s.audit(ctx, "oidc_logout", "", req.UserID, map[string]any{"clientId": req.ClientID, "sid": ""})
	}

	if ask {
		return confirmLogoutURL(ctx, req.ClientID), nil
	}

	return req.RedirectURI, nil
}

// logoutHintMaxAge is how old an id_token_hint may be to end, without asking,
// a sign-in it does not name.
const logoutHintMaxAge = time.Hour

// endBrowserSessions signs accounts of this browser out, next to the session
// that an id_token_hint names.
//
// With a hint, that is the hint's own account: the app may hold an ID token of
// an earlier sign-in, and the person who signs out there does not expect the
// account to stay signed in here. The single sign-on cookie proves which
// browser this is. Without it (an app's server, a cross-site form post) only the
// session in the hint ends, so an old ID token in the wrong hands never reaches
// the account's other devices.
//
// The cookie does not prove that the person asked: a cross-site GET carries it
// too. So an old hint (one from the browser's history, say) ends only its own
// session, and ask is true: the person has to confirm the rest.
//
// L6: a request with no id_token_hint is a cross-site GET away from signing
// the browser out everywhere, so it only ends sessions (of every account) after
// the user posted the confirmation form (see endSessionGate).
func (s *Store) endBrowserSessions(ctx context.Context, req *op.EndSessionRequest, hinted bool, hintSid string) (ask bool, err error) {
	confirmed, _ := ctx.Value(ctxKeyLogoutConfirmed).(bool)
	if !hinted && !confirmed {
		return false, nil
	}

	for _, value := range ssoValues(ssoFromContext(ctx)) {
		sso := s.ssoRow(value)
		if sso == nil || sso.Sid == hintSid || (hinted && !s.hintedAccount(req, sso)) {
			continue
		}

		if !mayEndNewer(ctx, req) {
			ask = true

			continue
		}

		if err := s.endSession(ctx, sso.Sid, sso.Subject, "signed out of the sign-in page", req.ClientID); err != nil {
			return false, err
		}
	}

	return ask, nil
}

// logoutRequest is what TerminateSessionFromRequest needs of the HTTP request.
type logoutRequest struct {
	method string
	carry  url.Values // the parameters of logoutCarry
}

func withLogoutRequest(r *http.Request) *http.Request {
	lr := logoutRequest{method: r.Method, carry: url.Values{}}

	for _, k := range logoutCarry {
		if v := r.Form.Get(k); v != "" {
			lr.carry.Set(k, v)
		}
	}

	return r.WithContext(context.WithValue(r.Context(), ctxKeyLogoutRequest, lr))
}

// mayEndNewer reports whether the request may end a newer sign-in of the hint's
// account without asking: the app got the hint a short time ago, or it is a
// POST, which carries the SameSite=Lax cookie only from this site.
func mayEndNewer(ctx context.Context, req *op.EndSessionRequest) bool {
	if req.IDTokenHintClaims == nil {
		return true // the person confirmed
	}

	if lr, _ := ctx.Value(ctxKeyLogoutRequest).(logoutRequest); lr.method == http.MethodPost {
		return true
	}

	return time.Since(req.IDTokenHintClaims.IssuedAt.AsTime()) <= logoutHintMaxAge
}

// confirmLogoutURL is the confirmation page, with the parameters of the request.
func confirmLogoutURL(ctx context.Context, clientID string) string {
	q := url.Values{}
	if lr, ok := ctx.Value(ctxKeyLogoutRequest).(logoutRequest); ok {
		q = lr.carry
	}

	q.Set("client_id", clientID)

	return mountPath + "/end_session?" + q.Encode()
}

// hintedAccount reports whether the browser's session is of the account that
// the id_token_hint names (record ids are unique per collection only).
func (s *Store) hintedAccount(req *op.EndSessionRequest, sso *ssoRow) bool {
	if sso.Subject != req.UserID {
		return false
	}

	c, err := s.findClient(req.ClientID)
	if err != nil {
		return false
	}

	col, err := c.collection()

	return err == nil && col.Id == sso.CollectionRef
}

// endSession revokes the Claviger session sid of the user, every OIDC token
// issued under it, the codes and authorize requests that still wait on it and
// the single sign-on sessions bound to it. A session that is not the user's (or
// is already gone) is left alone.
func (s *Store) endSession(ctx context.Context, sid, userID, reason, clientID string) error {
	var collectionRef string

	err := s.app.ConcurrentDB().NewQuery("SELECT [[collectionRef]] FROM {{" + core.CollectionNameSessions + "}} WHERE [[id]] = {:sid} AND [[recordRef]] = {:sub}").
		Bind(dbx.Params{"sid": sid, "sub": userID}).Row(&collectionRef)
	if err != nil {
		// not this user's session (or already gone)
		return nil //nolint:nilerr
	}

	if _, err := exec(s.app,
		"UPDATE {{"+core.CollectionNameSessions+"}} SET [[revoked]] = TRUE, [[revokedReason]] = {:reason} WHERE [[id]] = {:sid} AND [[revoked]] = FALSE",
		dbx.Params{"sid": sid, "reason": reason}); err != nil {
		return err
	}

	core.InvalidateSessionCache(s.app)

	for _, table := range []string{core.CollectionNameOAuthRefreshTokens, core.CollectionNameOAuthTokens} {
		if _, err := exec(s.app, "UPDATE {{"+table+"}} SET [[revoked]] = TRUE WHERE [[sid]] = {:sid}", dbx.Params{"sid": sid}); err != nil {
			return err
		}
	}

	if err := s.voidPending(sid); err != nil {
		return err
	}

	if _, err := exec(s.app, "DELETE FROM {{"+core.CollectionNameOAuthSso+"}} WHERE [[sid]] = {:sid}", dbx.Params{"sid": sid}); err != nil {
		return err
	}

	s.audit(ctx, "oidc_logout", collectionRef, userID, map[string]any{"clientId": clientID, "sid": sid})

	return nil
}

// voidPending refuses what a session started and did not finish: authorize
// requests that wait for consent or for their code to be exchanged, and
// approved devices that have not collected their tokens.
func (s *Store) voidPending(sid string) error {
	if sid == "" {
		return nil
	}

	if _, err := exec(s.app, "UPDATE {{"+core.CollectionNameOAuthRequests+"}} SET [[status]] = {:denied} "+
		"WHERE [[sid]] = {:sid} AND [[status]] IN ({:authn}, {:done}) AND [[codeUsed]] = FALSE",
		dbx.Params{"denied": statusDenied, "sid": sid, "authn": statusAuthenticated, "done": statusDone}); err != nil {
		return err
	}

	_, err := exec(s.app, "UPDATE {{"+core.CollectionNameOAuthDeviceCodes+"}} SET [[status]] = {:denied} "+
		"WHERE [[sid]] = {:sid} AND [[status]] IN ({:authn}, {:approved})",
		dbx.Params{"denied": deviceStatusDenied, "sid": sid, "authn": deviceStatusAuthenticated, "approved": deviceStatusApproved})

	return err
}

// liveAccount is the account of an authorize request whose sign-in still stands.
func (s *Store) liveAccount(row *requestRow) (*core.Record, error) {
	if err := s.accountAlive(row.Sid, row.CollectionRef, row.Subject); err != nil {
		return nil, err
	}

	return s.app.FindRecordById(row.CollectionRef, row.Subject)
}
