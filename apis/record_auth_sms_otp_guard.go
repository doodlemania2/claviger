package apis

import (
	"strconv"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/core"
)

// claimSMSOTPAttempt takes one of the smsOTPMaxAttempts guesses a code allows
// and reports whether it got one. It is a single conditional UPDATE, so any
// number of concurrent guesses together evaluate at most smsOTPMaxAttempts
// codes; a read of the count followed by a write of count+1 would let every
// guess of a burst see the same count.
func claimSMSOTPAttempt(app core.App, id string) bool {
	res, err := app.NonconcurrentDB().NewQuery(
		"UPDATE {{" + core.CollectionNameSMSOTPs + "}} SET [[attempts]] = [[attempts]] + 1 " +
			"WHERE [[id]] = {:id} AND [[attempts]] < {:max}",
	).Bind(dbx.Params{"id": id, "max": smsOTPMaxAttempts}).Execute()
	if err != nil {
		return false
	}

	n, err := res.RowsAffected()

	return err == nil && n == 1
}

// smsOTPSendAllowed spends one send from every budget of a code request: the
// client address and the collection per hour (when not turned off, see
// core.SMSOTPConfig.MaxSendsPerIPHour), and the destination number. Every send
// costs money and may reach a stranger's phone, so no budget depends on an
// optional setting. The budgets count requests, not texts, so the answer does
// not tell a known number from an unknown one.
func smsOTPSendAllowed(e *core.RequestEvent, collection *core.Collection, phone string) bool {
	cfg := collection.SMSOTP

	if n := cfg.SendsPerIPHour(); n > 0 &&
		!allowKeyed(e, "@claviger_smsotp_ip_1h_"+strconv.Itoa(n), collection.Id+":"+e.RealIP(),
			core.RateLimitRule{MaxRequests: n, Duration: 3600}) {
		return false
	}

	if n := cfg.SendsPerHour(); n > 0 &&
		!allowKeyed(e, "@claviger_smsotp_all_1h_"+strconv.Itoa(n), collection.Id,
			core.RateLimitRule{MaxRequests: n, Duration: 3600}) {
		return false
	}

	key := collection.Id + ":" + phone

	return allowKeyed(e, "@claviger_smsotp_15m", key, smsOTPPerNumberShort) &&
		allowKeyed(e, "@claviger_smsotp_day", key, smsOTPPerNumberDay)
}

// markSMSOTPPhoneVerified records that a code proved the number of record.
//
// An account that was never proved (no row in _smsOtpProofs) and whose verified
// flag is false may have been pre-created by someone else with this number
// (TDP-1047 U6), so that first proof takes the account back, in one
// transaction: a new random password (which refreshes the token key and ends
// every session), no email and the email not verified (kept when the collection
// requires one), and no linked OAuth2 identity, passkey or API key. An account
// that was proved before (a verified owner who changed the number) only gets
// the flag back, so a stolen session cannot use a code on its own number to
// wipe the owner's email and password.
func markSMSOTPPhoneVerified(e *core.RequestEvent, cfg core.SMSOTPConfig, record *core.Record) {
	if cfg.VerifiedField == "" {
		return
	}

	proved, err := core.HasSMSNumberProof(e.App, record)
	if err != nil {
		e.App.Logger().Error("Failed to read the number proof", "error", err, "recordId", record.Id)
		return
	}

	if record.GetBool(cfg.VerifiedField) {
		if !proved {
			// signed up by code, or verified by an operator
			if err := core.RecordSMSNumberProof(e.App, record); err != nil {
				e.App.Logger().Error("Failed to note the number proof", "error", err, "recordId", record.Id)
			}
		}

		return
	}

	err = e.App.RunInTransaction(func(txApp core.App) error {
		record.Set(cfg.VerifiedField, true)

		if !proved {
			if err := smsOTPTakeOver(txApp, record); err != nil {
				return err
			}
		}

		if err := core.RecordSMSNumberProof(txApp, record); err != nil {
			return err
		}

		return txApp.WithContext(auditContextAs(e, record)).Save(record)
	})
	if err != nil {
		e.App.Logger().Error("Failed to mark the phone number verified", "error", err, "recordId", record.Id)
	}
}

func smsOTPEmailRequired(col *core.Collection) bool {
	f, ok := col.Fields.GetByName(core.FieldNameEmail).(*core.EmailField)

	return ok && f != nil && f.Required
}

// smsOTPTakeOver takes an account back from whoever pre-created it (the changes
// stay in memory until the caller saves the record in the same transaction).
func smsOTPTakeOver(txApp core.App, record *core.Record) error {
	record.SetRandomPassword()

	if !smsOTPEmailRequired(record.Collection()) {
		record.SetEmail("")
		record.SetVerified(false)
	}

	return core.RemoveCredentialsForSMSTakeover(txApp, record)
}
