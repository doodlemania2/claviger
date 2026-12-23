package oidc

import (
	"context"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/core"
	"github.com/zitadel/oidc/v3/pkg/op"
)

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
// L6: a request with no id_token_hint is a cross-site GET away from signing
// the browser out everywhere, so it only ends sessions (of every account) after
// the user posted the confirmation form (see endSessionGate).
func (s *Store) endBrowserSessions(ctx context.Context, req *op.EndSessionRequest, hinted bool, hintSid string) error {
	confirmed, _ := ctx.Value(ctxKeyLogoutConfirmed).(bool)
	if !hinted && !confirmed {
		return nil
	}

	for _, value := range ssoValues(ssoFromContext(ctx)) {
		sso := s.ssoRow(value)
		if sso == nil || sso.Sid == hintSid || (hinted && !s.hintedAccount(req, sso)) {
			continue
		}

		if err := s.endSession(ctx, sso.Sid, sso.Subject, "signed out of the sign-in page", req.ClientID); err != nil {
			return err
		}
	}

	return nil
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
