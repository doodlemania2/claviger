package core

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
)

// Fork-local: the revocations that did not work when their erasure ran
// (docs/specs/erasure-provider-proof.md, "Apple tokens").

// scheduleErasureRevocation sets the time of the next try. The tokens stay as
// they were sealed, so this needs no key service; which of them are left is in
// the result of the request.
func scheduleErasureRevocation(req *Record, attempts int) {
	s := erasureSealedOf(req)
	if s == nil {
		return
	}

	s.Attempts = attempts
	s.Next = time.Now().Add(min(erasureRevokeFirstWait<<(attempts-1), erasureRevokeMaxWait))

	raw, _ := json.Marshal(s)
	req.Set(erasureTokenField, string(raw))
}

// RetryErasureRevocations tries the revocations that did not work when their
// erasure ran. It returns how many requests it looked at.
func RetryErasureRevocations(app App, now time.Time) (int, error) {
	if !ErasureAvailable(app) {
		return 0, nil
	}

	var reqs []*Record

	err := app.RecordQuery(CollectionNameDataRequests).
		AndWhere(dbx.HashExp{"type": DataRequestTypeErase}).
		AndWhere(dbx.In("state", DataRequestStateDone, DataRequestStatePartial, DataRequestStateFailed)).
		AndWhere(dbx.NewExp("[[" + erasureTokenField + "]] != ''")).
		Limit(100).
		All(&reqs)
	if err != nil {
		return 0, err
	}

	n := 0

	for _, req := range reqs {
		if s := erasureSealedOf(req); s != nil && s.Next.After(now) {
			continue
		}

		n++

		if err := retryErasureRevocation(app, req); err != nil {
			app.Logger().Warn("Failed to save a provider revocation", "request", req.Id, "error", err.Error())
		}
	}

	return n, nil
}

func retryErasureRevocation(app App, req *Record) error {
	ctx := context.Background()

	attempts := 1
	if s := erasureSealedOf(req); s != nil {
		attempts = s.Attempts + 1
	}

	res := &ErasureResult{}
	_ = req.UnmarshalJSONField("result", res)

	left, done := revokePendingTokens(app, ctx, req, res, attempts < erasureRevokeAttempts)

	settleErasureProviders(res, done, left)
	req.Set("result", res)

	if len(left) == 0 {
		dropErasureTokens(app, req)
	} else {
		scheduleErasureRevocation(req, attempts)
	}

	warnFailedRevocations(app, req, res)

	return app.UnsafeWithoutHooks().SaveNoValidate(req)
}

// revokePendingTokens makes one more try for each pending provider. It returns
// the ones to try again (none when this was the last time, or when the tokens
// are lost) and what was done.
func revokePendingTokens(app App, ctx context.Context, req *Record, res *ErasureResult, again bool) ([]ErasureProviderToken, map[string]string) {
	var left []ErasureProviderToken

	done := map[string]string{}

	col, err := app.FindCachedCollectionByNameOrId(req.GetString("collectionRef"))
	if err != nil {
		return nil, done
	}

	tokens, err := openErasureTokens(app, ctx, req)

	for _, p := range res.Providers {
		if p.Status != ErasureProviderPending {
			continue
		}

		i := slices.IndexFunc(tokens, func(t ErasureProviderToken) bool { return t.Provider == p.Provider })

		switch {
		case i >= 0 && revokeErasureToken(app, ctx, col, req.Id, tokens[i]):
			done[p.Provider] = ErasureProviderRevoked
		case again && (i >= 0 || errors.Is(err, errErasureTokensLocked)):
			left = append(left, ErasureProviderToken{Provider: p.Provider})
		}
	}

	return left, done
}

func warnFailedRevocations(app App, req *Record, res *ErasureResult) {
	for _, p := range res.Providers {
		if p.Status == ErasureProviderFailed {
			app.Logger().Warn("Gave up revoking a provider token of an erasure", "request", req.Id, "provider", p.Provider)
		}
	}
}

// settleErasureProviders moves the pending entries on: revoked, still pending,
// or failed for good.
func settleErasureProviders(res *ErasureResult, done map[string]string, left []ErasureProviderToken) {
	waiting := map[string]bool{}
	for _, t := range left {
		waiting[t.Provider] = true
	}

	for i := range res.Providers {
		p := &res.Providers[i]

		if p.Status != ErasureProviderPending || waiting[p.Provider] {
			continue
		}

		p.Status = ErasureProviderFailed
		if s := done[p.Provider]; s != "" {
			p.Status = s
		}
	}
}
