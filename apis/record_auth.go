package apis

import (
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/router"
)

// bindRecordAuthApi registers the auth record api endpoints and
// the corresponding handlers.
func bindRecordAuthApi(app core.App, rg *router.RouterGroup[*core.RequestEvent]) {
	// global oauth2 subscription redirect handler
	rg.GET("/oauth2-redirect", oauth2RedirectHandler).Bind(
		SkipSuccessActivityLog(), // skip success log as it could contain sensitive information in the url
	)
	// add again as POST in case of response_mode=form_post
	rg.POST("/oauth2-redirect", oauth2RedirectHandler).Bind(
		SkipSuccessActivityLog(), // skip success log as it could contain sensitive information in the url
	)
	rg.POST("/oauth2-redirect/confirm", oauth2RedirectConfirmHandler)

	// fork-local: the public page the sign-in window ends on (see oauth2_done.go)
	rg.GET("/oauth2-done", oauth2DonePage)
	rg.GET("/oauth2-done.js", oauth2DoneScript)

	sub := rg.Group("/collections/{collection}")

	sub.GET("/auth-methods", recordAuthMethods).Bind(
		collectionPathRateLimit("", "listAuthMethods"),
	)

	sub.POST("/auth-refresh", recordAuthRefresh).Bind(
		collectionPathRateLimit("", "authRefresh"),
		RequireSameCollectionContextAuth(""),
	)

	sub.POST("/auth-with-password", recordAuthWithPassword).Bind(
		collectionPathRateLimit("", "authWithPassword", "auth"),
		requireCaptcha(core.CaptchaActionLogin),
	)

	sub.POST("/auth-with-oauth2", recordAuthWithOAuth2).Bind(
		collectionPathRateLimit("", "authWithOAuth2", "auth"),
	)

	sub.POST("/request-otp", recordRequestOTP).Bind(
		collectionPathRateLimit("", "requestOTP"),
		requireCaptcha(core.CaptchaActionOTPRequest),
	)
	sub.POST("/auth-with-otp", recordAuthWithOTP).Bind(
		collectionPathRateLimit("", "authWithOTP", "auth"),
	)

	// fork-local (#178): sign in with a code sent by text message
	sub.POST("/request-sms-otp", recordRequestSMSOTP).Bind(
		collectionPathRateLimit("", "requestOTP"),
		requireCaptcha(core.CaptchaActionOTPRequest),
	)
	sub.POST("/auth-with-sms-otp", recordAuthWithSMSOTP).Bind(
		collectionPathRateLimit("", "authWithOTP", "auth"),
	)

	sub.POST("/auth-with-webauthn/register-begin", recordWebAuthnRegisterBegin).Bind(
		collectionPathRateLimit("", "webauthnRegisterBegin"),
		RequireSameCollectionContextAuth(""),
	)
	sub.POST("/auth-with-webauthn/register-finish", recordWebAuthnRegisterFinish).Bind(
		collectionPathRateLimit("", "webauthnRegisterFinish"),
		RequireSameCollectionContextAuth(""),
	)
	sub.POST("/auth-with-webauthn/login-begin", recordWebAuthnLoginBegin).Bind(
		collectionPathRateLimit("", "webauthnLoginBegin", "auth"),
		requireCaptcha(core.CaptchaActionPasskeyLogin),
	)
	sub.POST("/auth-with-webauthn/login-finish", recordWebAuthnLoginFinish).Bind(
		collectionPathRateLimit("", "webauthnLoginFinish", "auth"),
	)

	// usernameless (discoverable credential / conditional UI) sign-in
	sub.POST("/auth-with-webauthn/login-begin-discoverable", recordWebAuthnLoginBeginDiscoverable).Bind(
		collectionPathRateLimit("", "webauthnLoginBeginDiscoverable", "auth"),
	)
	sub.POST("/auth-with-webauthn/login-finish-discoverable", recordWebAuthnLoginFinishDiscoverable).Bind(
		collectionPathRateLimit("", "webauthnLoginFinishDiscoverable", "auth"),
	)

	// passkey step-up: a signed-in user proves a fresh passkey assertion and
	// receives a replacement token carrying it (see RequireFreshPasskey)
	sub.POST("/auth-with-webauthn/step-up-begin", recordWebAuthnStepUpBegin).Bind(
		collectionPathRateLimit("", "webauthnStepUpBegin"),
		RequireSameCollectionContextAuth(""),
	)
	sub.POST("/auth-with-webauthn/step-up-finish", recordWebAuthnStepUpFinish).Bind(
		collectionPathRateLimit("", "webauthnStepUpFinish"),
		RequireSameCollectionContextAuth(""),
	)

	// WebAuthn credential management (owner can list/delete own credentials)
	sub.GET("/auth-with-webauthn/credentials", recordWebAuthnListCredentials).Bind(
		collectionPathRateLimit("", "webauthnListCredentials"),
		RequireSameCollectionContextAuth(""),
	)
	sub.PATCH("/auth-with-webauthn/credentials/{credentialId}", recordWebAuthnPatchCredential).Bind(
		collectionPathRateLimit("", "webauthnPatchCredential"),
		RequireSameCollectionContextAuth(""),
	)
	sub.DELETE("/auth-with-webauthn/credentials/{credentialId}", recordWebAuthnDeleteCredential).Bind(
		collectionPathRateLimit("", "webauthnDeleteCredential"),
		RequireSameCollectionContextAuth(""),
		// deleting a passkey needs a passkey assertion from the last
		// webauthnStepUpMaxAge; the emailed passkey-reset flow replaces
		// credentials through its own endpoint and is not gated
		RequireFreshPasskey(webauthnStepUpMaxAge),
	)

	// WebAuthn admin recovery (superuser can clear all credentials for a user)
	sub.DELETE("/auth-with-webauthn/credentials-by-record/{id}", recordWebAuthnAdminClearCredentials).Bind(
		RequireSuperuserAuth(),
	)

	// WebAuthn self-service recovery via emailed reset token
	sub.POST("/request-passkey-reset", recordRequestPasskeyReset).Bind(
		collectionPathRateLimit("", "requestPasskeyReset"),
		requireCaptcha(core.CaptchaActionResetRequest),
	)
	sub.POST("/confirm-passkey-reset/begin", recordConfirmPasskeyResetBegin).Bind(
		collectionPathRateLimit("", "confirmPasskeyResetBegin"),
	)
	sub.POST("/confirm-passkey-reset/finish", recordConfirmPasskeyResetFinish).Bind(
		collectionPathRateLimit("", "confirmPasskeyResetFinish"),
	)

	sub.POST("/request-password-reset", recordRequestPasswordReset).Bind(
		collectionPathRateLimit("", "requestPasswordReset"),
		requireCaptcha(core.CaptchaActionResetRequest),
	)
	// fork-local: the same, for a username or another identity field
	sub.POST("/request-password-reset-by-identity", recordRequestPasswordResetByIdentity).Bind(
		collectionPathRateLimit("", "requestPasswordReset"),
		requireCaptcha(core.CaptchaActionResetRequest),
	)
	sub.POST("/confirm-password-reset", recordConfirmPasswordReset).Bind(
		collectionPathRateLimit("", "confirmPasswordReset"),
	)

	sub.POST("/request-verification", recordRequestVerification).Bind(
		collectionPathRateLimit("", "requestVerification"),
		requireCaptcha(core.CaptchaActionVerificationRequest),
	)
	sub.POST("/confirm-verification", recordConfirmVerification).Bind(
		collectionPathRateLimit("", "confirmVerification"),
	)
	// fork-local: "I did not create this account" (security audit 2)
	sub.POST("/reject-verification", recordRejectVerification).Bind(
		collectionPathRateLimit("", "confirmVerification"),
	)

	sub.POST("/request-email-change", recordRequestEmailChange).Bind(
		collectionPathRateLimit("", "requestEmailChange"),
		RequireSameCollectionContextAuth(""),
	)
	sub.POST("/confirm-email-change", recordConfirmEmailChange).Bind(
		collectionPathRateLimit("", "confirmEmailChange"),
	)

	// TOTP authenticator app second factor (see record_auth_totp.go)
	bindTOTPApi(sub)

	sub.POST("/impersonate/{id}", recordAuthImpersonate).Bind(RequireSuperuserAuth())
}

func findAuthCollection(e *core.RequestEvent) (*core.Collection, error) {
	collection, err := e.App.FindCachedCollectionByNameOrId(e.Request.PathValue("collection"))

	if err != nil || !collection.IsAuth() {
		return nil, e.NotFoundError("Missing or invalid auth collection context.", err)
	}

	return collection, nil
}
