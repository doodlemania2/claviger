package apis

import (
	"context"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/hook"
	"github.com/doodlemania2/claviger/tools/router"
	"github.com/doodlemania2/claviger/tools/security"
)

// Fork-local: the page /account/delete and what its script calls. Every call
// is a same-origin JSON request from the browser that opened the page first.
//
//	POST /api/account-deletion/state            what the page can show
//	POST /api/account-deletion/passkey/begin    a passkey, for this deletion only
//	POST /api/account-deletion/passkey/finish
//	POST /api/account-deletion/password
//	POST /api/account-deletion/provider         where to send the browser for a sign-in
//	POST /api/oauth2-same-window/erasure        the way back (the attempt's cookies have this path without https)
//	POST /api/account-deletion/confirm          the button: the only call that writes
//	POST /api/account-deletion/cancel

// how long the confirmation waits for the job, so that the page can say
// "deleted" when there is no grace period
const hostedErasureWait = 5 * time.Second

func bindHostedErasure(app core.App, rg *router.RouterGroup[*core.RequestEvent]) {
	g := rg.Group("/account-deletion")
	g.POST("/status", hostedErasureStatus)
	g.POST("/state", hostedErasureCall(hostedErasureState))
	g.POST("/passkey/begin", hostedErasureCall(hostedErasurePasskeyBegin))
	g.POST("/passkey/finish", hostedErasureCall(hostedErasurePasskeyFinish))
	g.POST("/password", hostedErasureCall(hostedErasurePasswordProof))
	g.POST("/provider", hostedErasureCall(hostedErasureProviderLeave))
	g.POST("/confirm", hostedErasureCall(hostedErasureConfirm))
	g.POST("/cancel", hostedErasureCall(hostedErasureCancel))
	g.POST("/keep", pendingErasureKeep)
	rg.POST("/oauth2-same-window/erasure", hostedErasureCall(hostedErasureProviderReturn))

	app.OnServe().Bind(&hook.Handler[*core.ServeEvent]{
		Id:       "__clvHostedErasurePage__",
		Priority: 9998,
		Func: func(se *core.ServeEvent) error {
			se.Router.GET(hostedErasurePath, hostedErasurePage)

			return se.Next()
		},
	})
}

var hostedErasureTemplates = template.Must(template.Must(orgsPageTemplates.Clone()).Parse(versionOrgsAssetRefs(`
{{define "accountdelete"}}{{template "head" .}}
<main class="card" id="app" data-page="account-delete" data-request="{{.Request}}">
<h1>{{.Title}}</h1>
<p class="sub" id="who" hidden></p>
<p id="status" class="msg err" role="alert" hidden></p>
<section id="prove" hidden>
<p>{{.Text.T "orgs.erasure.hosted.prove"}}</p>
<button id="passkey" type="button" hidden>{{.Text.T "orgs.erasure.hosted.passkey"}}</button>
<div id="providers"></div>
<form id="pw" hidden>
<label>{{.Text.T "orgs.erasure.hosted.password"}}<input name="password" type="password" autocomplete="current-password" required></label>
<button type="submit" class="secondary">{{.Text.T "orgs.erasure.hosted.continue"}}</button>
</form>
</section>
<section id="confirm" hidden>
<p id="plan"></p>
<div id="disconnect" hidden>
<p class="muted">{{.Text.T "orgs.erasure.hosted.disconnect"}}</p>
<div id="disconnectButtons"></div>
</div>
<button id="delete" type="button">{{.Text.T "orgs.erasure.hosted.delete"}}</button>
</section>
<button id="cancel" type="button" class="secondary" hidden>{{.Text.T "orgs.erasure.hosted.cancel"}}</button>
<p id="back" hidden><a id="return" href="#">{{.Text.T "orgs.erasure.hosted.return"}}</a></p>
</main>
<script type="module" src="/orgs/assets/accountdelete.js"></script>
</body></html>{{end}}
`)))

// hostedErasurePage is a shell: it shows nothing about the account. The first
// browser to open it is the only one that can go on.
func hostedErasurePage(e *core.RequestEvent) error {
	orgsPageHeaders(e)

	text := NewPageText(e, "")
	ref := e.Request.URL.Query().Get("request")
	bind := security.RandomString(40)

	bound := len(ref) <= 100 && hostedErasures(e.App).update(ref, func(a *hostedErasure) bool {
		if a.bindHash != "" {
			return false
		}

		a.bindHash = oauth2SameWindowHash(bind)

		return true
	})
	if bound {
		e.SetCookie(hostedErasureCookie(e, ref, bind))
	}

	return hostedErasureTemplates.ExecuteTemplate(e.Response, "accountdelete", struct {
		Text           *PageText
		Title, Request string
	}{text, text.T("orgs.erasure.hosted.title"), ref})
}

func hostedErasureCookie(e *core.RequestEvent, ref, value string) *http.Cookie {
	name := "claviger_erasure_" + oauth2SameWindowHash(ref)[:16]
	secure := oauth2SameWindowSecure(e)

	if secure {
		name = "__Host-" + name
	}

	return &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: int(hostedErasureLifetime / time.Second),
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: secure,
	}
}

// hostedErasureFailure is an answer the page has a message for.
type hostedErasureFailure struct {
	status int
	code   string
}

func (f *hostedErasureFailure) Error() string { return f.code }

func hostedErasureFail(e *core.RequestEvent, f *hostedErasureFailure) error {
	return e.JSON(f.status, map[string]any{
		"status": f.status, "message": "The account deletion could not continue.", "data": map[string]any{"code": f.code},
	})
}

type hostedErasureForm struct {
	Request      string `json:"request"`
	Provider     string `json:"provider"`
	State        string `json:"state"`
	Password     string `json:"password"`
	SessionToken string `json:"sessionToken"`
}

// hostedErasureCtx is one call of the page's script.
type hostedErasureCtx struct {
	*core.RequestEvent

	attempt hostedErasure // a copy
	form    hostedErasureForm
	body    []byte
	rec     *core.Record
	methods *hostedErasureMethods
}

// reload reads the attempt again after a change.
func (c *hostedErasureCtx) reload() {
	c.attempt, _ = hostedErasures(c.App).get(c.attempt.ref)
}

func (c *hostedErasureCtx) update(fn func(a *hostedErasure)) bool {
	return hostedErasures(c.App).update(c.attempt.ref, func(a *hostedErasure) bool {
		fn(a)

		return true
	})
}

// hostedErasureCall loads the attempt for the browser it belongs to.
func hostedErasureCall(fn func(c *hostedErasureCtx) error) func(e *core.RequestEvent) error {
	return func(e *core.RequestEvent) error {
		e.Response.Header().Set("Cache-Control", "no-store")

		c, err := hostedErasureLoad(e)
		if err == nil {
			err = fn(c)
		}

		var f *hostedErasureFailure
		if errors.As(err, &f) {
			return hostedErasureFail(e, f)
		}

		return err
	}
}

func hostedErasureLoad(e *core.RequestEvent) (*hostedErasureCtx, error) {
	gone := &hostedErasureFailure{http.StatusGone, "gone"}

	if !oauth2SameWindowJSON(e) {
		return nil, gone
	}

	c := &hostedErasureCtx{RequestEvent: e}

	var err error
	if c.body, err = readWebAuthnFinishBody(e); err != nil {
		return nil, err
	}

	if json.Unmarshal(c.body, &c.form) != nil {
		return nil, gone
	}

	a, ok := hostedErasures(e.App).get(c.form.Request)
	if !ok || !a.live() {
		return nil, gone
	}

	cookie, err := e.Request.Cookie(hostedErasureCookie(e, a.ref, "").Name)
	if err != nil || !oauth2SameWindowSameHash(a.bindHash, cookie.Value) {
		return nil, &hostedErasureFailure{http.StatusForbidden, "other_browser"}
	}

	c.attempt = a

	c.rec, err = e.App.FindRecordById(a.collection, a.subject)
	if err != nil || core.IsBanned(e.App, c.rec) {
		return nil, gone
	}

	c.methods, err = hostedErasureMethodsOf(e.App, c.rec)

	return c, err
}

// ---- what the page shows --------------------------------------------------------

func hostedErasureNames(e *core.RequestEvent, list []core.OAuth2ProviderConfig) []map[string]string {
	out := make([]map[string]string, 0, len(list))

	for i := range list {
		if p, err := hostedErasureProvider(e, &list[i]); err == nil {
			out = append(out, map[string]string{"name": list[i].Name, "label": p.DisplayName()})
		}
	}

	return out
}

// hostedErasureMask is enough of an address to recognize one's own. The page
// belongs to whoever opened it first, which can be someone else.
func hostedErasureMask(email string) string {
	name, domain, ok := strings.Cut(email, "@")
	if !ok || name == "" || domain == "" {
		return ""
	}

	out := string([]rune(name)[:1]) + "***@" + string([]rune(domain)[:1]) + "***"
	if i := strings.LastIndex(domain, "."); i > 0 {
		out += domain[i:]
	}

	return out
}

// hostedErasureState answers with the step the person is at.
func hostedErasureState(c *hostedErasureCtx) error {
	out := map[string]any{"account": hostedErasureMask(c.rec.Email())}

	if !c.attempt.proof.fresh() {
		out["step"] = "prove"
		out["passkey"] = c.methods.passkey
		out["password"] = c.methods.password
		out["providers"] = []any{}

		if !c.methods.only {
			out["providers"] = hostedErasureNames(c.RequestEvent, c.methods.providers)
		}

		return c.JSON(http.StatusOK, out)
	}

	plan := core.HostedErasurePlan(c.App, c.rec.Collection(), c.attempt.proof.assurance)

	out["account"] = c.rec.Email()
	out["step"] = "confirm"
	out["email"] = plan.Email
	out["days"] = plan.Days
	out["disconnect"] = hostedErasureNames(c.RequestEvent, c.methods.revocable(c.attempt.tokens))

	return c.JSON(http.StatusOK, out)
}

// proved stores a proof and answers with the next step.
func (c *hostedErasureCtx) proved(p *hostedErasureProof, token *core.ErasureProviderToken) error {
	ok := c.update(func(a *hostedErasure) {
		// a sign-in made only to disconnect a provider does not replace a proof
		if !a.proof.fresh() {
			a.proof = p
		}

		if token != nil {
			kept := make([]core.ErasureProviderToken, 0, len(a.tokens)+1)

			for _, t := range a.tokens {
				if t.Provider != token.Provider {
					kept = append(kept, t)
				}
			}

			a.tokens = append(kept, *token)
		}
	})
	if !ok {
		return &hostedErasureFailure{http.StatusGone, "gone"}
	}

	c.reload()

	return hostedErasureState(c)
}

// ---- the proofs -------------------------------------------------------------------

func hostedErasurePasskeyBegin(c *hostedErasureCtx) error {
	if !c.methods.passkey {
		return &hostedErasureFailure{http.StatusBadRequest, "passkey"}
	}

	if err := checkRateLimit(c.RequestEvent, webauthnStepUpRateRule+c.rec.Id, core.RateLimitRule{MaxRequests: 10, Duration: 180}); err != nil {
		return &hostedErasureFailure{http.StatusTooManyRequests, "rate_limited"}
	}

	options, token, err := beginOwnPasskeyAssertion(c.App, c.rec, hostedErasurePurpose(c.attempt.ref))
	if err != nil {
		return c.InternalServerError("Failed to begin the passkey check.", err)
	}

	return c.JSON(http.StatusOK, map[string]any{"options": options, "sessionToken": token})
}

func hostedErasurePasskeyFinish(c *hostedErasureCtx) error {
	id, err := finishOwnPasskeyAssertion(c.App, c.rec, hostedErasurePurpose(c.attempt.ref), c.form.SessionToken, c.body)
	if err != nil {
		return &hostedErasureFailure{http.StatusBadRequest, "passkey"}
	}

	return c.proved(&hostedErasureProof{
		method: core.ErasureProofPasskey, at: time.Now(), assurance: hostedErasurePasskeyWorth(c.App, c.rec, id),
	}, nil)
}

func hostedErasurePasswordProof(c *hostedErasureCtx) error {
	if !c.methods.password {
		return &hostedErasureFailure{http.StatusForbidden, "password"}
	}

	if f := hostedErasurePassword(c.RequestEvent, c.rec, c.form.Password); f != nil {
		return f
	}

	return c.proved(&hostedErasureProof{
		method: core.ErasureProofPassword, at: time.Now(), assurance: core.ErasureAssuranceKnown,
	}, nil)
}

// hostedErasureMaySignIn: a provider is no proof for an account that has had a
// passkey for a while. Once there is a proof, a sign-in can still fetch a token to revoke.
func hostedErasureMaySignIn(c *hostedErasureCtx, name string) *core.OAuth2ProviderConfig {
	cfg := c.methods.provider(name)
	if cfg == nil || (!c.attempt.proof.fresh() && c.methods.only) {
		return nil
	}

	return cfg
}

func hostedErasureProviderLeave(c *hostedErasureCtx) error {
	cfg := hostedErasureMaySignIn(c, c.form.Provider)
	if cfg == nil {
		return &hostedErasureFailure{http.StatusBadRequest, "provider"}
	}

	to, err := hostedErasureLeave(c.RequestEvent, &c.attempt, c.rec, cfg)
	if err != nil {
		return hostedErasureProviderError(c, err)
	}

	return c.JSON(http.StatusOK, map[string]any{"url": to})
}

func hostedErasureProviderReturn(c *hostedErasureCtx) error {
	f, _ := oauth2SameWindowRedeem(c.RequestEvent, c.form.State, hostedErasurePurpose(c.attempt.ref))
	if f == nil {
		return &hostedErasureFailure{http.StatusBadRequest, "provider"}
	}

	cfg := hostedErasureMaySignIn(c, f.provider)
	if cfg == nil {
		return &hostedErasureFailure{http.StatusBadRequest, "provider"}
	}

	proof, token, err := hostedErasureReturn(c.RequestEvent, &c.attempt, c.rec, f, cfg)
	if err != nil {
		return hostedErasureProviderError(c, err)
	}

	return c.proved(proof, token)
}

func hostedErasureProviderError(c *hostedErasureCtx, err error) error {
	switch {
	case errors.Is(err, errHostedErasureBusy):
		return &hostedErasureFailure{http.StatusTooManyRequests, "rate_limited"}
	case errors.Is(err, errHostedErasureWrongAccount), errors.Is(err, errHostedErasureStale):
		return &hostedErasureFailure{http.StatusForbidden, err.Error()}
	}

	c.App.Logger().Warn("The provider sign-in of an account deletion failed", "userIP", c.RealIP())

	return &hostedErasureFailure{http.StatusBadRequest, "provider"}
}

// ---- the end ------------------------------------------------------------------------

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
