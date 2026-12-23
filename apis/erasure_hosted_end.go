package apis

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/doodlemania2/claviger/core"
)

// Fork-local: how an attempt on the page /account/delete ends.

func hostedErasureCancel(c *hostedErasureCtx) error {
	if !c.update(func(a *hostedErasure) { a.status = core.ErasureStatusCancelled }) {
		return &hostedErasureFailure{http.StatusGone, "gone"}
	}

	hostedErasures(c.App).end(c.attempt.ref, core.ErasureStatusCancelled, "")

	return c.JSON(http.StatusOK, map[string]any{
		"result": core.ErasureStatusCancelled, "url": c.attempt.returnTo(core.ErasureStatusCancelled),
	})
}

// hostedErasureConfirm spends the proof: one confirmation, whatever comes of it.
func hostedErasureConfirm(c *hostedErasureCtx) error {
	if !c.attempt.proof.fresh() {
		c.update(func(a *hostedErasure) { a.proof, a.tokens = nil, nil })

		return &hostedErasureFailure{http.StatusForbidden, "proof_expired"}
	}

	if !c.update(func(a *hostedErasure) { a.status = hostedErasureConfirming }) {
		return &hostedErasureFailure{http.StatusGone, "gone"}
	}

	a := &c.attempt

	// the browser going away must not stop it half way
	ctx := core.WithAuditContext(context.WithoutCancel(c.Request.Context()), core.NewAuditActorFromRecord(c.rec), c.RealIP())

	req, err := core.RequestHostedErasure(c.App, core.HostedErasureInput{
		Subject: c.rec, Proof: a.proof.method, Provider: a.proof.provider, Assurance: a.proof.assurance,
		Client: a.client, StatusToken: a.statusToken, Tokens: a.tokens, IP: c.RealIP(), Ctx: ctx,
	})
	if err != nil {
		code := core.ErasureCodeInternal

		var ee *core.ErasureError
		if errors.As(err, &ee) {
			code = ee.Code
		} else {
			c.App.Logger().Error("A confirmed account deletion failed", "error", err)
		}

		hostedErasures(c.App).end(a.ref, core.ErasureStatusFailed, code)

		return c.JSON(http.StatusOK, map[string]any{
			"result": core.ErasureStatusFailed, "code": code, "url": a.returnTo(core.ErasureStatusFailed),
		})
	}

	st := hostedErasureAwait(c, req)
	hostedErasures(c.App).end(a.ref, st.Status, st.Code)

	return c.JSON(http.StatusOK, map[string]any{
		"result": hostedErasureResult(st.Status), "state": st.Status, "code": st.Code, "url": a.returnTo(st.Status),
	})
}

// hostedErasureAwait gives a job that starts at once a few seconds to end.
func hostedErasureAwait(c *hostedErasureCtx, req *core.Record) *core.HostedErasureState {
	deadline := time.Now().Add(hostedErasureWait)

	for {
		st := core.HostedErasureStateOf(c.App, req)
		if st.Status != core.ErasureStatusProcessing || time.Now().After(deadline) {
			return st
		}

		time.Sleep(100 * time.Millisecond)

		if fresh, err := c.App.FindRecordById(core.CollectionNameDataRequests, req.Id); err == nil {
			req = fresh
		}
	}
}
