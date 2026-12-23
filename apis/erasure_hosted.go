package apis

import (
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/security"
)

// Fork-local: deleting an account on the hosted page /account/delete, for an
// app that holds no proof itself (docs/specs/erasure-provider-proof.md).
//
//	StartHostedErasure                        called by the OpenID Connect provider for an app's access token
//	POST /api/me/erasure/hosted               the same for a record token (no return address)
//	POST /api/account-deletion/status         {statusToken}: how a deletion stands
//	GET  /account/delete?request=...          the page
//	POST /api/account-deletion/...            what the page's script calls (erasure_hosted_page.go)
//
// An attempt lives in memory until the person confirms it: nothing is written
// before that, and a restart only means starting again. With several replicas
// the page and the status call need sticky routing until then
// (docs/datastores.md, "What stays per replica").

const (
	hostedErasureStoreKey = "@clvHostedErasure"
	hostedErasurePath     = "/account/delete"

	hostedErasureLifetime = 15 * time.Minute
	hostedErasureProofAge = 5 * time.Minute

	// an attempt that ended is remembered this long for its status token
	hostedErasureMemory = 24 * time.Hour

	hostedErasureMax         = 10000
	hostedErasureStartsPerHr = 20
	hostedErasureMaxState    = 1000
)

// how an attempt stands before (or without) a request in the database
const (
	hostedErasureWaiting    = "waiting"
	hostedErasureConfirming = "processing"
)

// hostedErasureProof is what the person showed, and when.
type hostedErasureProof struct {
	method    string // core.ErasureProof...
	provider  string
	assurance core.ErasureAssurance
	at        time.Time
}

func (p *hostedErasureProof) fresh() bool {
	return p != nil && time.Since(p.at) < hostedErasureProofAge
}

// hostedErasure is one attempt.
type hostedErasure struct {
	ref         string
	collection  string
	subject     string
	client      string
	clientName  string
	returnURL   string
	state       string
	statusToken string
	expires     time.Time

	bindHash string // the browser that opened the page first
	nonce    string // of the provider attempt under way
	leftAt   time.Time
	proof    *hostedErasureProof
	mailed   *hostedErasureCode
	tokens   []core.ErasureProviderToken

	status string // hostedErasureWaiting, ...Confirming, or a final core.ErasureStatus...
	code   string
}

// live reports whether the page can still do something with the attempt.
func (a *hostedErasure) live() bool {
	return a.status == hostedErasureWaiting && time.Now().Before(a.expires)
}

type hostedErasureStore struct {
	mu       sync.Mutex
	attempts map[string]*hostedErasure
	byStatus map[string]string // hash of the status token -> ref
}

func hostedErasures(app core.App) *hostedErasureStore {
	return app.Store().GetOrSet(hostedErasureStoreKey, func() any {
		return &hostedErasureStore{attempts: map[string]*hostedErasure{}, byStatus: map[string]string{}}
	}).(*hostedErasureStore)
}

func (s *hostedErasureStore) put(a *hostedErasure) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	var ended *hostedErasure // the oldest one that is over

	for ref, old := range s.attempts {
		if time.Since(old.expires) > hostedErasureMemory {
			s.remove(ref)
		} else if !old.live() && old.status != hostedErasureConfirming {
			old.tokens, old.proof, old.mailed = nil, nil, nil // nothing outlives its use

			if ended == nil || old.expires.Before(ended.expires) {
				ended = old
			}
		}
	}

	// one that is over only answers its status token: it makes room
	if len(s.attempts) >= hostedErasureMax && ended != nil {
		s.remove(ended.ref)
	}

	if len(s.attempts) >= hostedErasureMax {
		return false
	}

	s.attempts[a.ref] = a
	s.byStatus[oauth2SameWindowHash(a.statusToken)] = a.ref

	return true
}

func (s *hostedErasureStore) remove(ref string) {
	if a := s.attempts[ref]; a != nil {
		delete(s.byStatus, oauth2SameWindowHash(a.statusToken))
		delete(s.attempts, ref)
	}
}

// get returns a copy of the attempt.
func (s *hostedErasureStore) get(ref string) (hostedErasure, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	a := s.attempts[ref]
	if a == nil {
		return hostedErasure{}, false
	}

	return *a, true
}

// update changes a live attempt. It reports false when there is none (any
// more), or when fn does.
func (s *hostedErasureStore) update(ref string, fn func(a *hostedErasure) bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	a := s.attempts[ref]

	return a != nil && a.live() && fn(a)
}

// end moves an attempt to its last state and forgets what it held.
func (s *hostedErasureStore) end(ref, status, code string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if a := s.attempts[ref]; a != nil {
		a.status, a.code = status, code
		a.tokens, a.proof, a.mailed = nil, nil, nil
	}
}

func (s *hostedErasureStore) byStatusToken(token string) (hostedErasure, bool) {
	s.mu.Lock()
	ref := s.byStatus[oauth2SameWindowHash(token)]
	s.mu.Unlock()

	return s.get(ref)
}

// HostedErasureStart asks for a deletion page for one person.
type HostedErasureStart struct {
	// Subject is the account. The caller has checked the token that names it.
	Subject *core.Record

	// Client and ClientName are the app that asks, if it is an OAuth client.
	Client     string
	ClientName string

	// ReturnURL is where the page sends the browser at the end. The caller has
	// checked that it is registered for the client. State comes back with it.
	ReturnURL string
	State     string
}

// HostedErasureStarted is the answer to a start.
type HostedErasureStarted struct {
	// URL is the page to open in the person's browser.
	URL string

	// StatusToken lets a server ask how the deletion stands. It is returned
	// once and is never part of a URL.
	StatusToken string

	ExpiresIn int
}

// StartHostedErasure opens an attempt. It changes nothing about the account.
// A refusal is a *core.ErasureError.
func StartHostedErasure(e *core.RequestEvent, in HostedErasureStart) (*HostedErasureStarted, error) {
	if len(in.State) > hostedErasureMaxState {
		return nil, &core.ErasureError{Status: http.StatusBadRequest, Code: "invalid_state", Message: "The state is too long."}
	}

	limit := storedLimiter(e.App, "__clvHostedErasureStart__", "hosted-erasure-start", hostedErasureStartsPerHr, time.Hour)
	if ok, _ := limit.Allow(in.Subject.Collection().Id + "/" + in.Subject.Id); !ok {
		return nil, errHostedErasureBusy
	}

	if in.Subject.IsSuperuser() || core.IsBanned(e.App, in.Subject) {
		return nil, &core.ErasureError{Status: http.StatusForbidden, Code: core.ErasureCodeForbidden, Message: "This account cannot be deleted here."}
	}

	if err := core.CheckErasure(e.App, in.Subject); err != nil {
		return nil, err
	}

	a := &hostedErasure{
		ref:         security.RandomString(40),
		collection:  in.Subject.Collection().Id,
		subject:     in.Subject.Id,
		client:      in.Client,
		clientName:  in.ClientName,
		returnURL:   in.ReturnURL,
		state:       in.State,
		statusToken: security.RandomString(40),
		expires:     time.Now().Add(hostedErasureLifetime),
		status:      hostedErasureWaiting,
	}

	if !hostedErasures(e.App).put(a) {
		return nil, errHostedErasureBusy
	}

	return &HostedErasureStarted{
		URL:         strings.TrimRight(e.App.Settings().Meta.AppURL, "/") + hostedErasurePath + "?request=" + a.ref,
		StatusToken: a.statusToken,
		ExpiresIn:   int(hostedErasureLifetime / time.Second),
	}, nil
}

var errHostedErasureBusy = &core.ErasureError{
	Status: http.StatusTooManyRequests, Code: "rate_limited", Message: "Too many requests, please try again later.",
}

// HostedErasureStatus says how the deletion of a status token stands, or nil
// when the token is unknown. The database knows more than the memory.
func HostedErasureStatus(app core.App, statusToken string) (*core.HostedErasureState, error) {
	st, err := core.HostedErasureStatus(app, statusToken)
	if err != nil || st != nil {
		return st, err
	}

	a, ok := hostedErasures(app).byStatusToken(statusToken)
	if !ok {
		return nil, nil
	}

	if a.status == hostedErasureWaiting && !a.live() {
		return &core.HostedErasureState{Status: core.ErasureStatusExpired}, nil
	}

	return &core.HostedErasureState{Status: a.status, Code: a.code}, nil
}

// HostedErasureStatusLimit counts a status request of an address.
func HostedErasureStatusLimit(e *core.RequestEvent) bool {
	limit := storedLimiter(e.App, "__clvHostedErasureStatus__", "hosted-erasure-status", 600, time.Minute)
	ok, _ := limit.Allow(e.RealIP())

	return ok
}

// result is the word the return address gets. It is a hint for the app, not
// proof of anything.
func hostedErasureResult(status string) string {
	switch status {
	case core.ErasureStatusDeleted, core.ErasureStatusCancelled, core.ErasureStatusFailed:
		return status
	}

	return "pending"
}

// returnTo is the return address with the result, or "" when there is none.
func (a *hostedErasure) returnTo(status string) string {
	if a.returnURL == "" {
		return ""
	}

	u, err := url.Parse(a.returnURL)
	if err != nil {
		return ""
	}

	q := u.Query()
	q.Set("result", hostedErasureResult(status))

	if a.state != "" {
		q.Set("state", a.state)
	}

	u.RawQuery = q.Encode()

	return u.String()
}

// hostedErasureSelf is POST /api/me/erasure/hosted: the page for a person with
// a record token who has neither a passkey nor a password.
func hostedErasureSelf(e *core.RequestEvent) error {
	out, err := StartHostedErasure(e, HostedErasureStart{Subject: e.Auth})
	if err != nil {
		return erasureHTTP(e, err)
	}

	return e.JSON(http.StatusOK, map[string]any{"url": out.URL, "statusToken": out.StatusToken, "expiresIn": out.ExpiresIn})
}

func hostedErasureStatus(e *core.RequestEvent) error {
	if !HostedErasureStatusLimit(e) {
		return e.TooManyRequestsError("Too many requests, please try again later.", nil)
	}

	form := struct {
		StatusToken string `form:"statusToken" json:"statusToken"`
	}{}
	if err := e.BindBody(&form); err != nil {
		return e.BadRequestError("Invalid request.", err)
	}

	st, err := HostedErasureStatus(e.App, form.StatusToken)
	if err != nil {
		return e.InternalServerError("", err)
	}

	if st == nil {
		return e.NotFoundError("Unknown status token.", nil)
	}

	e.Response.Header().Set("Cache-Control", "no-store")

	out := map[string]any{"status": st.Status}
	if st.Code != "" {
		out["code"] = st.Code
	}

	if !st.At.IsZero() {
		out["at"] = st.At.UTC().Format(time.RFC3339)
	}

	return e.JSON(http.StatusOK, out)
}
