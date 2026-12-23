package apis

import (
	"database/sql"
	"errors"
	"net/http"
	"time"

	validation "ganigeorgiev.com/pocketbase/ozzo-validation/v4"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/mails"
	"github.com/doodlemania2/claviger/tools/routine"
	"github.com/doodlemania2/claviger/tools/security"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/spf13/cast"
)

// Fork-local: passkey enrolment helpers (the notice of a new passkey, the
// second factor of a passkey reset), kept out of the WebAuthn handlers to hold
// their size caps.

// webauthnPurposePasskeyReset marks a registration session opened through
// the emailed passkey-reset token (after its TOTP check).
const webauthnPurposePasskeyReset = "passkeyreset"

// webauthnPurposePasskeyTakeover marks one that skipped the TOTP check, because
// the account was unverified and the TOTP is not its real owner's.
const webauthnPurposePasskeyTakeover = "passkeytakeover"

// passkeyResetProvesAddress reports whether redeeming token (verified by the
// caller) proves the address of the unverified account record for the first time.
func passkeyResetProvesAddress(record *core.Record, token string) bool {
	claims, _ := security.ParseUnverifiedJWT(token)

	// a link that staff handed over in person proves nothing about the mailbox
	if cast.ToBool(claims[core.TokenClaimStaffIssued]) {
		return false
	}

	return !record.Verified() && record.Email() != "" && cast.ToString(claims[core.TokenClaimEmail]) == record.Email()
}

// passkeyResetPurpose runs the second factor check of a passkey reset and returns
// the purpose of its session. The owner of the address of an unverified account
// takes it over, so whoever pre-registered it must not block them with a TOTP.
func passkeyResetPurpose(e *core.RequestEvent, record *core.Record, form *recordConfirmPasskeyResetBeginForm) (string, error) {
	if passkeyResetProvesAddress(record, form.Token) {
		return webauthnPurposePasskeyTakeover, nil
	}

	return webauthnPurposePasskeyReset, requireResetSecondFactor(e, record, form.TOTPCode)
}

// webauthnRegisteredResponse tells the owner about the new passkey (it skips
// TOTP, so an unexpected one must be noticed) and answers the registration. A
// mail failure never fails the registration.
func webauthnRegisteredResponse(e *core.RequestEvent, record *core.Record, wcRecord *core.WebAuthnCredential) error {
	app, name := e.App, wcRecord.Name()
	routine.FireAndForget(func() {
		if err := mails.SendPasskeyAddedNotice(app, record, name); err != nil {
			app.Logger().Warn("Failed to send the new passkey notice", "error", err)
		}
	})

	return e.JSON(http.StatusCreated, map[string]any{
		"id":   wcRecord.Id,
		"name": wcRecord.Name(),
	})
}

// passkeyResetSessionMismatch reports whether a stored WebAuthn session is not
// the passkey-reset registration of the token owner. A session that skipped the
// TOTP check is good only while the reset still is a takeover.
func passkeyResetSessionMismatch(entry *webauthnSessionEntry, record *core.Record, takeover bool) bool {
	if entry.Decoy || entry.RecordId != record.Id {
		return true
	}

	return entry.Purpose != webauthnPurposePasskeyReset && (entry.Purpose != webauthnPurposePasskeyTakeover || !takeover)
}

// smsOTPAttemptAllowed spends one attempt of the sign-in by text message. One
// fixed limiter, the otpId is only the key inside it (L2): a request-chosen id
// must not allocate a never-evicted limiter object.
func smsOTPAttemptAllowed(e *core.RequestEvent, otpId string) bool {
	return allowKeyed(e, "@claviger_smsotp_auth", otpId, core.RateLimitRule{MaxRequests: smsOTPMaxAttempts, Duration: 180})
}

// requireResetSecondFactor demands a valid TOTP or backup code when the
// account has an active TOTP enrollment. Accounts without one are untouched.
func requireResetSecondFactor(e *core.RequestEvent, record *core.Record, code string) error {
	t, err := core.FindTOTPByRecord(e.App, record)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return e.InternalServerError("Failed to load the TOTP state.", err)
	}
	if !t.Enabled() {
		return nil
	}

	if code == "" {
		return e.BadRequestError("An error occurred while validating the submitted data.", validation.Errors{
			"totpCode": validation.NewError("validation_required", "A TOTP or backup code is required for this account."),
		})
	}

	// the wrong-guess budget is per account, not per address (review 4)
	attempt, err := reserveProofAttempt(e, "pkreset", record)
	if err != nil {
		return err
	}

	ok, err := verifySecondFactor(auditContextAs(e, record), e.App, t, code, true)
	if err != nil {
		attempt.right() // no verdict on the code: do not charge it
		return e.InternalServerError("Failed to verify the code.", err)
	}
	if !ok {
		return e.BadRequestError("Invalid code.", validation.Errors{
			"totpCode": validation.NewError("validation_invalid_totp", "Invalid or expired code."),
		})
	}
	attempt.right()

	return nil
}

// storeWebAuthnSessionFor is storeWebAuthnSession for a specific ceremony purpose.
func storeWebAuthnSessionFor(app core.App, session *webauthn.SessionData, recordId string, decoy bool, purpose string) string {
	ensureWebAuthnGC(app)

	entry := &webauthnSessionEntry{
		Session:   session,
		ExpiresAt: time.Now().Add(webauthnSessionTTL),
		RecordId:  recordId,
		Decoy:     decoy,
		Purpose:   purpose,
	}

	// opportunistic prune so we don't immediately evict a non-expired entry
	evictExpiredWebAuthnSessions(app)
	if countWebAuthnSessions(app) >= webauthnSessionMaxEntries {
		evictOldestWebAuthnSession(app)
	}

	token := security.RandomString(32)
	app.Store().Set(webauthnSessionPrefix+token, entry)
	putSharedWebAuthnSession(app, token, entry) // several replicas (#106 M7)
	return token
}
