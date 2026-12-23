package apis

import (
	"net/http"
	"time"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/security"
	"github.com/golang-jwt/jwt/v5"
	"github.com/spf13/cast"
)

// Fork-local: signing in to an account that is locked because it is due for
// deletion (docs/erasure.md, "Changing your mind").

const (
	pendingErasureCode     = "pending_erasure"
	pendingErasureKeepType = "erasureKeep"
	pendingErasureKeepLife = 10 * time.Minute
)

// pendingErasureSignIn runs when a sign-in succeeded, before the lock is
// checked. A passkey cancels the deletion, as it always did. After a sign-in
// with a provider or the password the person is asked first: the answer is a
// refusal that says when the account goes, with a token to keep it. The token
// only cancels that deletion. It is no session.
func pendingErasureSignIn(e *core.RequestEvent, rec *core.Record, method string) error {
	switch method {
	case core.MFAMethodWebAuthn:
		core.CancelPendingErasureForAccount(e.App, e.Request.Context(), rec, e.RealIP())

		return nil
	case core.MFAMethodOAuth2, core.MFAMethodPassword:
	default:
		return nil
	}

	req := core.PendingErasureOf(e.App, rec)
	if req == nil {
		return nil
	}

	// under another ban a cancelled deletion would change nothing, and the
	// answer stays the usual one
	ban := core.FindActiveBan(e.App, rec.Collection().Id, rec.Id)
	if ban == nil || ban.GetString("reason") != core.BanReasonPendingErasure {
		return nil
	}

	token, err := security.NewJWT(jwt.MapClaims{
		"type": pendingErasureKeepType, "collectionId": rec.Collection().Id, "id": rec.Id, "request": req.Id,
	}, pendingErasureKeepKey(rec), pendingErasureKeepLife)
	if err != nil {
		return e.InternalServerError("", err)
	}

	refusal := e.BadRequestError("This account is due for deletion.", nil)
	refusal.Data = map[string]any{"erasure": map[string]any{
		"code": pendingErasureCode, "message": refusal.Message,
		"until": req.GetDateTime("graceUntil").Time().UTC().Format(time.RFC3339), "keepToken": token,
	}}

	return refusal
}

func pendingErasureKeepKey(rec *core.Record) string {
	return rec.TokenKey() + rec.Collection().AuthToken.Secret
}

// pendingErasureKeep is POST /api/account-deletion/keep {token}: the button
// "Keep my account" of the sign-in page.
func pendingErasureKeep(e *core.RequestEvent) error {
	e.Response.Header().Set("Cache-Control", "no-store")

	form := struct {
		Token string `json:"token"`
	}{}

	if !oauth2SameWindowJSON(e) || e.BindBody(&form) != nil {
		return hostedErasureFail(e, &hostedErasureFailure{http.StatusGone, "gone"})
	}

	rec, req := pendingErasureOfToken(e.App, form.Token)
	if req == nil {
		return hostedErasureFail(e, &hostedErasureFailure{http.StatusGone, "gone"})
	}

	ctx := core.WithAuditContext(e.Request.Context(), core.NewAuditActorFromRecord(rec), e.RealIP())
	if err := core.CancelErasure(e.App, ctx, req, rec, "sign_in", e.RealIP()); err != nil {
		return erasureHTTP(e, err)
	}

	return e.JSON(http.StatusOK, map[string]any{"kept": true})
}

// pendingErasureOfToken returns the account and the deletion a keep token is
// for, while that deletion can still be cancelled.
func pendingErasureOfToken(app core.App, token string) (*core.Record, *core.Record) {
	unsafe, err := security.ParseUnverifiedJWT(token)
	if err != nil {
		return nil, nil
	}

	rec, err := app.FindRecordById(cast.ToString(unsafe["collectionId"]), cast.ToString(unsafe["id"]))
	if err != nil || !rec.Collection().IsAuth() || rec.TokenKey() == "" {
		return nil, nil // without a secret anyone could sign one
	}

	claims, err := security.ParseJWT(token, pendingErasureKeepKey(rec))
	if err != nil || cast.ToString(claims["type"]) != pendingErasureKeepType {
		return nil, nil
	}

	req := core.PendingErasureOf(app, rec)
	if req == nil || req.Id != cast.ToString(claims["request"]) {
		return nil, nil
	}

	return rec, req
}
