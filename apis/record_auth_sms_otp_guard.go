package apis

import (
	"crypto/subtle"
	"strconv"
	"strings"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/security"
	"github.com/doodlemania2/claviger/tools/types"
)

// claimSMSOTPAttempt takes one of the smsOTPMaxAttempts guesses a code allows.
// It is a single conditional UPDATE, so any number of concurrent guesses
// together evaluate at most smsOTPMaxAttempts codes; a read of the count
// followed by a write of count+1 would let every guess of a burst see the same
// count. granted is false when the code has no attempt left (or is gone); err
// is a database failure, which says nothing about the count.
func claimSMSOTPAttempt(app core.App, id string) (granted bool, err error) {
	res, err := app.NonconcurrentDB().NewQuery(
		"UPDATE {{" + core.CollectionNameSMSOTPs + "}} SET [[attempts]] = [[attempts]] + 1 " +
			"WHERE [[id]] = {:id} AND [[attempts]] < {:max}",
	).Bind(dbx.Params{"id": id, "max": smsOTPMaxAttempts}).Execute()
	if err != nil {
		return false, err
	}

	n, err := res.RowsAffected()

	return n == 1, err
}

// smsOTPSpent reports whether the code has used all its attempts (cleanup: the
// last wrong guess deletes the row, a later one would find it refused anyway).
func smsOTPSpent(app core.App, id string) bool {
	row, err := app.FindRecordById(core.CollectionNameSMSOTPs, id)

	return err == nil && row.GetInt("attempts") >= smsOTPMaxAttempts
}

// smsOTPSendAllowed spends one request from the budgets of a code request:
// the client address per hour (when not turned off, see
// core.SMSOTPConfig.MaxSendsPerIPHour) and the destination number. Every send
// costs money and may reach a stranger's phone, so no budget depends on an
// optional setting. They count requests, so the answer does not tell a known
// number from an unknown one.
func smsOTPSendAllowed(e *core.RequestEvent, collection *core.Collection, phone string) bool {
	cfg := collection.SMSOTP

	if n := cfg.SendsPerIPHour(); n > 0 &&
		!allowKeyed(e, "@claviger_smsotp_ip_1h_"+strconv.Itoa(n), collection.Id+":"+e.RealIP(),
			core.RateLimitRule{MaxRequests: n, Duration: 3600}) {
		return false
	}

	key := collection.Id + ":" + phone

	return allowKeyed(e, "@claviger_smsotp_15m", key, smsOTPPerNumberShort) &&
		allowKeyed(e, "@claviger_smsotp_day", key, smsOTPPerNumberDay)
}

// smsOTPCollectionBudgetAllowed spends one text from the collection's hourly
// budget. It is called only when a text is about to be queued.
func smsOTPCollectionBudgetAllowed(e *core.RequestEvent, collection *core.Collection) bool {
	n := collection.SMSOTP.SendsPerHour()
	if n <= 0 || e.HasSuperuserAuth() {
		return true
	}

	if allowKeyed(e, "@claviger_smsotp_all_1h_"+strconv.Itoa(n), collection.Id,
		core.RateLimitRule{MaxRequests: n, Duration: 3600}) {
		return true
	}

	// the caller answers 200 with a made-up otpId (a 429 would tell a known
	// number from an unknown one), so the operator learns of it here
	e.App.Logger().Warn("SMS code send budget of the collection is exhausted: codes are not being sent",
		"collection", collection.Name, "sendsPerHour", n)

	return false
}

// storeSMSOTP replaces the live code of the number with a new one and returns
// its row and the plain code. record is nil for a number with no account yet.
func storeSMSOTP(e *core.RequestEvent, collection *core.Collection, record *core.Record, phone string) (*core.Record, string, error) {
	otpCol, err := e.App.FindCachedCollectionByNameOrId(core.CollectionNameSMSOTPs)
	if err != nil {
		return nil, "", err
	}

	// one live code per number: a new one replaces the old
	db := e.App.NonconcurrentDB()
	now := types.NowDateTime()
	_, _ = db.Delete(core.CollectionNameSMSOTPs, dbx.Or(
		dbx.NewExp("[[expires]] < {:now}", dbx.Params{"now": now.String()}),
		dbx.HashExp{"collectionRef": collection.Id, "phone": phone},
	)).Execute()

	cfg := collection.SMSOTP
	code := security.RandomStringWithAlphabet(cfg.CodeLength(), "0123456789")

	row := core.NewRecord(otpCol)
	row.Set("collectionRef", collection.Id)
	if record != nil {
		row.Set("recordRef", record.Id)
	}
	row.Set("phone", phone)
	row.Set("codeHash", smsOTPCodeHash(collection.Id, phone, code))
	row.Set("attempts", 0)
	row.Set("expires", now.Add(time.Duration(cfg.CodeDuration())*time.Second))

	return row, code, e.App.Save(row)
}

// markSMSOTPPhoneVerified records that a code proved the number of record.
//
// An account with a verified email address is not taken over: its number was only
// a claim and comes off, unless its signed-in owner is the one confirming it
// (smsFirstProof, audit 2 A2-12). Otherwise:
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
func markSMSOTPPhoneVerified(e *core.RequestEvent, cfg core.SMSOTPConfig, record *core.Record) error {
	if cfg.VerifiedField == "" {
		return nil
	}

	proved, err := core.HasSMSNumberProof(e.App, record)
	if err != nil {
		e.App.Logger().Error("Failed to read the number proof", "error", err, "recordId", record.Id)
		return err
	}

	if record.GetBool(cfg.VerifiedField) {
		if !proved {
			noteSMSNumberProof(e, record)
		}

		return nil
	}

	takeOver, err := smsFirstProof(e, record, proved)
	if err != nil {
		return err
	}

	err = e.App.RunInTransaction(func(txApp core.App) error {
		// every write of the takeover carries the audit actor
		txApp = txApp.WithContext(auditContextAs(e, record))

		record.Set(cfg.VerifiedField, true)

		if takeOver {
			if err := smsOTPTakeOver(txApp, record); err != nil {
				return err
			}
		}

		if err := core.RecordSMSNumberProof(txApp, record); err != nil {
			return err
		}

		return txApp.Save(record)
	})
	if err != nil {
		// nothing was stored (the transaction rolled back), and the record in
		// memory carries a token key that never was: no session may come of it
		e.App.Logger().Error("Failed to mark the phone number verified", "error", err, "recordId", record.Id)
	}

	return err
}

// noteSMSNumberProof writes the proof row of a number whose flag is already set
// (signed up by code, or verified by an operator).
func noteSMSNumberProof(e *core.RequestEvent, record *core.Record) {
	if err := core.RecordSMSNumberProof(e.App, record); err != nil {
		e.App.Logger().Error("Failed to note the number proof", "error", err, "recordId", record.Id)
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

// checkSMSOTPCode finds the code row of the form and checks the submitted code
// against it, spending one of its attempts. It returns the row, or the reason
// (for the log; the client always gets the same answer) the code is refused.
func checkSMSOTPCode(e *core.RequestEvent, collection *core.Collection, form *authWithSMSOTPForm) (*core.Record, string) {
	row, err := e.App.FindRecordById(core.CollectionNameSMSOTPs, form.OTPId)
	if signInFault(e, err) != nil {
		return nil, "unknown code id"
	}

	if row.GetString("collectionRef") != collection.Id {
		return nil, "the code is for another collection"
	}

	if !row.GetDateTime("expires").Time().After(time.Now()) {
		_ = e.App.Delete(row)
		return nil, "the code has expired"
	}

	want := row.GetString("codeHash")
	got := smsOTPCodeHash(collection.Id, row.GetString("phone"), strings.TrimSpace(form.Code))

	// the attempt is claimed before the code is compared, with one atomic
	// UPDATE, so guesses that arrive together cannot all see the same count
	granted, err := claimSMSOTPAttempt(e.App, row.Id)
	if signInFault(e, err) != nil {
		// not a verdict on the code: keep it, refuse this request
		e.App.Logger().Error("Failed to count a sign-in code attempt", "error", err)
		return nil, "the attempt could not be counted"
	}

	if !granted {
		_ = e.App.Delete(row)
		return nil, "too many wrong codes"
	}

	if subtle.ConstantTimeCompare([]byte(want), []byte(got)) != 1 {
		if smsOTPSpent(e.App, row.Id) {
			_ = e.App.Delete(row)
		}

		return nil, "incorrect code"
	}

	return row, ""
}
