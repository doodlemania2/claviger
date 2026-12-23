package core

import (
	"context"

	"ganigeorgiev.com/pocketbase/dbx"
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
// account). It reports whether one was cancelled.
func CancelPendingErasureForAccount(app App, ctx context.Context, account *Record, ip string) bool {
	req := PendingErasureOf(app, account)
	if req == nil {
		return false
	}

	if err := CancelErasure(app, ctx, req, account, "passkey", ip); err != nil {
		app.Logger().Warn("Failed to cancel the erasure on a passkey sign-in", "request", req.Id, "error", err.Error())

		return false
	}

	return true
}
