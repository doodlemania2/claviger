package apis

import (
	"net/http"
	"time"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/security"
)

// Fork-local: an emailed code as the proof of a deletion, for people who sign
// in with one. The code is made for this page: it is no sign-in code, lives in
// the attempt, and the email says what it is for.

const (
	hostedErasureCodeLife  = 10 * time.Minute
	hostedErasureCodeTries = 5
	hostedErasureCodesPerH = 5 // emails for one account
)

// hostedErasureCode is the code an attempt waits for.
type hostedErasureCode struct {
	hash    string
	expires time.Time
	tries   int
}

func hostedErasureCodeSend(c *hostedErasureCtx) error {
	if !c.methods.code {
		return &hostedErasureFailure{http.StatusForbidden, "code"}
	}

	limit := storedLimiter(c.App, "__clvHostedErasureCode__", "hosted-erasure-code", hostedErasureCodesPerH, time.Hour)
	if ok, _ := limit.Allow(c.rec.Collection().Id + "/" + c.rec.Id); !ok {
		return &hostedErasureFailure{http.StatusTooManyRequests, "rate_limited"}
	}

	code := security.RandomStringWithAlphabet(8, "0123456789")

	if core.ErasureCodeNotifier == nil {
		return &hostedErasureFailure{http.StatusServiceUnavailable, "code_mail"}
	}

	if err := core.ErasureCodeNotifier(c.App, c.rec, code); err != nil {
		c.App.Logger().Warn("Failed to send the code of an account deletion", "error", err.Error())

		return &hostedErasureFailure{http.StatusServiceUnavailable, "code_mail"}
	}

	sent := &hostedErasureCode{hash: oauth2SameWindowHash(code), expires: time.Now().Add(hostedErasureCodeLife)}
	if !c.update(func(a *hostedErasure) { a.mailed = sent }) {
		return &hostedErasureFailure{http.StatusGone, "gone"}
	}

	return c.JSON(http.StatusOK, map[string]any{"sent": true})
}

func hostedErasureCodeProof(c *hostedErasureCtx) error {
	wrong := &hostedErasureFailure{http.StatusBadRequest, "code"}

	if !c.methods.code {
		return wrong
	}

	// guesses over several pages count together
	if err := checkRateLimit(c.RequestEvent, "@pb_gdpr_erase_code_"+c.rec.Id, core.RateLimitRule{MaxRequests: 10, Duration: 600}); err != nil {
		return &hostedErasureFailure{http.StatusTooManyRequests, "rate_limited"}
	}

	right := false

	c.update(func(a *hostedErasure) {
		s := a.mailed
		if s == nil || s.tries >= hostedErasureCodeTries || time.Now().After(s.expires) {
			return
		}

		s.tries++

		if right = oauth2SameWindowSameHash(s.hash, c.form.Code); right {
			a.mailed = nil // once
		}
	})

	if !right {
		return wrong
	}

	return c.proved(&hostedErasureProof{
		method: core.ErasureProofCode, at: time.Now(), assurance: core.ErasureAssuranceKnown,
	}, nil)
}
