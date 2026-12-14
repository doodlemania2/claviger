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

// markSMSOTPPhoneVerified sets the verified flag of a number a code just
// proved. An account whose number nobody had proved may have been pre-created
// by someone else with this number (TDP-1047 U6), so the first proof also ends
// every session that account already has: its token key is refreshed.
func markSMSOTPPhoneVerified(e *core.RequestEvent, cfg core.SMSOTPConfig, record *core.Record) {
	if cfg.VerifiedField == "" || record.GetBool(cfg.VerifiedField) {
		return
	}

	record.Set(cfg.VerifiedField, true)
	record.RefreshTokenKey()

	if err := e.App.WithContext(auditContextAs(e, record)).Save(record); err != nil {
		e.App.Logger().Error("Failed to mark the phone number verified", "error", err, "recordId", record.Id)
	}
}
