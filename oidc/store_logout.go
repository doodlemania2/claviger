package oidc

import (
	"context"

	"github.com/zitadel/oidc/v3/pkg/op"
)

// endBrowserSessions signs every account of the browser out when nothing says
// which one is leaving.
//
// L6: a request with no id_token_hint is a cross-site GET away from signing
// the browser out everywhere, so it only ends sessions after the user posted
// the confirmation form (see endSessionGate).
func (s *Store) endBrowserSessions(ctx context.Context, req *op.EndSessionRequest, hinted bool, hintSid string) error {
	confirmed, _ := ctx.Value(ctxKeyLogoutConfirmed).(bool)

	if hintSid != "" || (!hinted && !confirmed) {
		return nil
	}

	for _, value := range ssoValues(ssoFromContext(ctx)) {
		if sso := s.ssoRow(value); sso != nil {
			if err := s.endSession(ctx, sso.Sid, sso.Subject, "signed out of the sign-in page", req.ClientID); err != nil {
				return err
			}
		}
	}

	return nil
}
