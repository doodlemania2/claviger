package core

import (
	"database/sql"
	"errors"
	"strings"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
)

// Fork-local (Claviger #88): is the account of an erase request gone? Apps
// delete their own data for good on that answer (HostedErasureStatus), so every
// doubt is a no.

// erasureAccountGone: the account is erased, or its record was deleted another
// way. A job may still have work left.
func erasureAccountGone(app App, req *Record) bool {
	_, gone := erasureAccountGoneAt(app, req)

	return gone
}

// erasureAccountGoneAt also says when, if a request that ended knows.
func erasureAccountGoneAt(app App, req *Record) (time.Time, bool) {
	var unknown time.Time

	ref := req.GetString("recordRef")
	if ref == "" {
		return unknown, false
	}

	// a collection that is missing, or was imported anew after the request,
	// says nothing about its people
	asked := req.GetDateTime("created")

	col, err := app.FindCachedCollectionByNameOrId(req.GetString("collectionRef"))
	if err != nil || col.Created.After(asked) {
		return unknown, false
	}

	if strings.HasPrefix(ref, erasurePseudonymPrefix) {
		return erasedUnderPseudonym(app, req)
	}

	r, err := app.FindRecordById(col, ref)

	gone := errors.Is(err, sql.ErrNoRows) || (err == nil && IsErasedAccount(r))

	return req.GetDateTime("completedAt").Time(), gone
}

// erasedUnderPseudonymMax bounds the work of one status call.
const erasedUnderPseudonymMax = 200

// erasedUnderPseudonym: a later erasure of the same person put the pseudonym in
// the request, but it does so before it reaches the account, and may have given
// up in between. So the later one has to say that it got there.
func erasedUnderPseudonym(app App, req *Record) (time.Time, bool) {
	pseudonym := req.GetString("recordRef")

	var (
		unknown time.Time
		later   []*Record
	)

	err := app.RecordQuery(CollectionNameDataRequests).
		AndWhere(dbx.HashExp{"type": DataRequestTypeErase, "collectionRef": req.GetString("collectionRef")}).
		AndWhere(dbx.Or(
			dbx.HashExp{"recordRef": pseudonym, "state": []any{DataRequestStateDone, DataRequestStatePartial}},
			dbx.HashExp{"state": DataRequestStateFailed},
		)).
		AndWhere(dbx.NewExp("[[created]] >= {:asked}", dbx.Params{"asked": req.GetDateTime("created").String()})).
		OrderBy("created DESC").
		Limit(erasedUnderPseudonymMax).
		All(&later)
	if err != nil {
		return unknown, false
	}

	for _, r := range later {
		ref := r.GetString("recordRef")

		switch {
		case r.GetString("state") != DataRequestStateFailed:
			if !erasureKeptAccount(app, r) {
				return r.GetDateTime("completedAt").Time(), true
			}
		case strings.HasPrefix(ref, erasurePseudonymPrefix): // knows no more than req
		case ErasurePseudonym(app, ref) == pseudonym && erasureAccountGone(app, r):
			return r.GetDateTime("completedAt").Time(), true
		}
	}

	return unknown, false
}
