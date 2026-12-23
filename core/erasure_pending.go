package core

import (
	"context"
	"encoding/json"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/tools/types"
)

// Fork-local: a sign-in of someone whose account is locked for an erasure.

// PendingErasureOf returns the request that locks the account during its grace
// period, or nil.
func PendingErasureOf(app App, account *Record) *Record {
	if account == nil || !ErasureAvailable(app) {
		return nil
	}

	var reqs []*Record

	err := app.RecordQuery(CollectionNameDataRequests).
		AndWhere(dbx.HashExp{
			"type": DataRequestTypeErase, "state": DataRequestStateGrace,
			"collectionRef": account.Collection().Id, "recordRef": account.Id,
		}).
		Limit(1).
		All(&reqs)
	if err != nil || len(reqs) == 0 {
		return nil
	}

	return reqs[0]
}

// CancelPendingErasureForAccount cancels the erasure that locks the account,
// after the person proved who they are with a passkey (the sign-in of a locked
// account). newSignIn: see KeepPendingErasure. It reports whether one was cancelled.
func CancelPendingErasureForAccount(app App, ctx context.Context, account *Record, ip string, newSignIn bool) bool {
	req := PendingErasureOf(app, account)
	if req == nil {
		return false
	}

	if err := KeepPendingErasure(app, ctx, req, account, "passkey", ip, newSignIn); err != nil {
		app.Logger().Warn("Failed to cancel the erasure on a passkey sign-in", "request", req.Id, "error", err.Error())

		return false
	}

	return true
}

// erasureKeptByNewSignIn is the key in the meta of a cancelled request.
const erasureKeptByNewSignIn = "keptByNewSignIn"

// KeepPendingErasure cancels the erasure after a sign-in of the locked account.
// newSignIn says that the sign-in was added to the account lately: it may be a
// thief's, so it starts no cool-down for the owner's next deletion.
func KeepPendingErasure(app App, ctx context.Context, req, account *Record, via, ip string, newSignIn bool) error {
	if !newSignIn {
		return CancelErasure(app, ctx, req, account, via, ip)
	}

	meta := erasureMeta(req)
	meta[erasureKeptByNewSignIn] = true

	raw, err := json.Marshal(meta)
	if err != nil {
		return err
	}

	return cancelErasure(app, ctx, req, account, via, ip, dbx.Params{"meta": string(raw)})
}

// ---- the reminder ---------------------------------------------------------------

const (
	erasureRemindBefore  = 48 * time.Hour
	erasureRemindMinDays = 3 // a shorter wait has only just been announced
	erasureReminded      = "reminded"
)

// ErasureReminderNotifier emails that an account is deleted soon. The mails
// package sets it.
var ErasureReminderNotifier func(app App, rec *Record, until time.Time) error

// remindPendingErasures writes once to the people whose waiting period, started
// on the hosted page, is almost over.
func remindPendingErasures(app App, now time.Time) {
	if ErasureReminderNotifier == nil {
		return
	}

	date := func(t time.Time) string {
		d, _ := types.ParseDateTime(t)

		return d.String()
	}

	last := ""

	for {
		var reqs []*Record

		err := app.RecordQuery(CollectionNameDataRequests).
			AndWhere(dbx.HashExp{"type": DataRequestTypeErase, "state": DataRequestStateGrace}).
			AndWhere(dbx.NewExp("[[graceUntil]] > {:now} AND [[graceUntil]] <= {:soon} AND [[id]] > {:last}",
				dbx.Params{"now": date(now), "soon": date(now.Add(erasureRemindBefore)), "last": last})).
			OrderBy("id ASC").
			Limit(200).
			All(&reqs)
		if err != nil {
			app.Logger().Warn("Failed to load the erasures to remind of", "error", err.Error())

			return
		}

		if len(reqs) == 0 {
			return
		}

		for _, req := range reqs {
			if err := remindPendingErasure(app, req); err != nil {
				app.Logger().Warn("Failed to remind a person of their erasure", "request", req.Id, "error", err.Error())
			}
		}

		last = reqs[len(reqs)-1].Id
	}
}

func remindPendingErasure(app App, req *Record) error {
	meta := erasureMeta(req)
	days, _ := meta["graceDays"].(float64)

	if meta["proof"] == nil || meta[erasureReminded] != nil || days < erasureRemindMinDays {
		return nil
	}

	subject, err := erasureSubjectOf(app, req)
	if err != nil || !erasureUsableEmail(subject) {
		return err
	}

	meta[erasureReminded] = true

	raw, err := json.Marshal(meta)
	if err != nil {
		return err
	}

	// marked first: better no reminder than one every ten minutes
	res, err := app.NonconcurrentDB().Update(CollectionNameDataRequests,
		dbx.Params{"meta": string(raw)}, dbx.HashExp{"id": req.Id, "state": DataRequestStateGrace}).Execute()
	if err != nil {
		return err
	}

	if n, _ := res.RowsAffected(); n != 1 {
		return nil // kept at this moment
	}

	return ErasureReminderNotifier(app, subject, req.GetDateTime("graceUntil").Time())
}
