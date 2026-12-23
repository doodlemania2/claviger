package core

import (
	"context"
	"net/http"
	"slices"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/tools/security"
	"github.com/doodlemania2/claviger/tools/types"
)

// Fork-local: an erasure the person asked for and proved on the hosted page
// /account/delete (docs/specs/erasure-provider-proof.md).

// The ways a person can prove a deletion.
const (
	ErasureProofPasskey  = "passkey"
	ErasureProofPassword = "password"
	ErasureProofProvider = "provider"
)

// The states HostedErasureStatus reports.
const (
	ErasureStatusConfirmEmail = "confirm_email"
	ErasureStatusScheduled    = "scheduled"
	ErasureStatusProcessing   = "processing"
	ErasureStatusDeleted      = "deleted"
	ErasureStatusCancelled    = "cancelled"
	ErasureStatusExpired      = "expired"
	ErasureStatusFailed       = "failed"

	// ErasureCodeAccountKept is the failure of a run that had to keep the
	// account itself. It never says why (a legal hold is not disclosed).
	ErasureCodeAccountKept = "account_kept"

	// ErasureCodeInternal is a run that gave up on an error.
	ErasureCodeInternal = "internal"
)

// how long after its grace period a request whose creation was interrupted is
// picked up by the job
const erasureInterruptedMargin = 10 * time.Minute

// HostedErasureInput is a proved request for the erasure of one's own account.
type HostedErasureInput struct {
	Subject *Record

	// Proof is ErasureProofPasskey, ErasureProofPassword or
	// ErasureProofProvider; Provider names the provider of the last one.
	Proof    string
	Provider string

	// Strong is true when a real sign-in took place moments ago. Only then can
	// the collection's skipEmail setting apply.
	Strong bool

	// Client is the OAuth client that started the deletion, if any.
	Client string

	// StatusToken is the token its server asks for the result with.
	StatusToken string

	// Tokens are revoked at the provider when the erasure runs.
	Tokens []ErasureProviderToken

	IP  string
	Ctx context.Context
}

// ErasureSkipsEmail reports whether a proved request of an account of the
// collection starts without the emailed confirmation.
func ErasureSkipsEmail(app App, col *Collection, strong bool) bool {
	return strong && erasurePolicy(app, col).SkipEmail
}

// CheckErasure returns the refusal the person's erasure would meet now, if
// any (last_guardian, last_owner, or one that is already confirmed).
func CheckErasure(app App, subject *Record) error {
	if !ErasureAvailable(app) {
		return erasureErr(http.StatusNotFound, ErasureCodeNotAvailable, "Erasure is not available.")
	}

	if err := erasurePreflight(app, subject); err != nil {
		return err
	}

	open, err := openErasures(app, subject)
	if err != nil {
		return err
	}

	for _, r := range open {
		if !replaceableErasure(r) {
			return erasureErr(http.StatusConflict, ErasureCodeActive, "An erasure for this person is already in progress.")
		}
	}

	return nil
}

// openErasures are the requests about the person that have not ended.
func openErasures(app App, subject *Record) ([]*Record, error) {
	var reqs []*Record

	err := app.RecordQuery(CollectionNameDataRequests).
		AndWhere(dbx.HashExp{
			"type": DataRequestTypeErase, "collectionRef": subject.Collection().Id, "recordRef": subject.Id,
		}).
		AndWhere(dbx.In("state", DataRequestStateAwaitingConfirmation, DataRequestStateGrace, DataRequestStateQueued, DataRequestStateRunning)).
		All(&reqs)

	return reqs, err
}

// replaceableErasure: the person's own request that waits for the emailed link
// gives way to one they just proved.
func replaceableErasure(r *Record) bool {
	return r.GetString("state") == DataRequestStateAwaitingConfirmation && erasureMeta(r)["mode"] == ErasureModeSelf
}

// RequestHostedErasure records a proved request. It then waits for the emailed
// link, or, when the collection's settings allow it for this proof, starts the
// grace period (or the job) at once.
func RequestHostedErasure(app App, in HostedErasureInput) (*Record, error) {
	if in.Ctx == nil {
		in.Ctx = context.Background()
	}

	if in.Subject == nil || !in.Subject.Collection().IsAuth() || in.Subject.IsSuperuser() || in.Proof == "" {
		return nil, erasureErr(http.StatusForbidden, ErasureCodeForbidden, "You can only ask for the erasure of your own account.")
	}

	skipEmail := ErasureSkipsEmail(app, in.Subject.Collection(), in.Strong)
	if !skipEmail && !erasureUsableEmail(in.Subject) {
		return nil, erasureErr(http.StatusConflict, ErasureCodeNoEmail,
			"There is no usable email address to send the confirmation to.")
	}

	if err := CheckErasure(app, in.Subject); err != nil {
		return nil, err
	}

	return startHostedErasure(app, in, skipEmail)
}

func startHostedErasure(app App, in HostedErasureInput, skipEmail bool) (*Record, error) {
	ctx, days := in.Ctx, ErasureGraceDaysFor(app, in.Subject.Collection())

	req, emailToken, err := createHostedErasure(app, ctx, in, skipEmail, days)
	if err != nil {
		return nil, err
	}

	if skipEmail {
		err = startErasureGrace(app, ctx, req, in.Subject, in.Subject, in.IP, days)
	} else {
		err = sendErasureConfirmation(app, ctx, req, in.Subject, emailToken, days)
	}

	if err != nil {
		return nil, err
	}

	return app.FindRecordById(CollectionNameDataRequests, req.Id)
}

func createHostedErasure(app App, ctx context.Context, in HostedErasureInput, skipEmail bool, days int) (*Record, string, error) {
	col, err := app.FindCachedCollectionByNameOrId(CollectionNameDataRequests)
	if err != nil {
		return nil, "", err
	}

	emailToken := security.RandomString(40)

	var req *Record

	err = app.RunInTransaction(func(txApp App) error {
		open, err := openErasures(txApp, in.Subject)
		if err != nil {
			return err
		}

		for _, r := range open {
			if !replaceableErasure(r) {
				return erasureErr(http.StatusConflict, ErasureCodeActive, "An erasure for this person is already in progress.")
			}

			if err := CancelErasure(txApp, ctx, r, in.Subject, "replaced", in.IP); err != nil {
				return err
			}
		}

		req = newHostedErasure(col, in, days)

		if skipEmail {
			// startErasureGrace sets the real date. Should the process stop
			// before it does, the job still picks the request up.
			req.Set("state", DataRequestStateGrace)
			req.Set("graceUntil", types.NowDateTime().Add(time.Duration(days)*24*time.Hour+erasureInterruptedMargin))
		} else {
			req.Set("state", DataRequestStateAwaitingConfirmation)
			req.Set("tokenHash", erasureHash(emailToken))
			req.Set("tokenExpires", types.NowDateTime().Add(erasureTokenLifetime))
		}

		if err := sealErasureTokens(txApp, ctx, req, in.Tokens); err != nil {
			return err
		}

		if err := txApp.WithContext(ctx).Save(req); err != nil {
			return err
		}

		return writeErasureAudit(txApp, ctx, AuditActionErasureRequest, req, in.Subject, in.IP, map[string]any{
			"subjectCollection": in.Subject.Collection().Name,
			"subjectId":         in.Subject.Id,
			"mode":              ErasureModeSelf,
			"dueAt":             req.GetString("dueAt"),
			"confirmation":      !skipEmail,
			"proof":             in.Proof,
			"provider":          in.Provider,
			"client":            in.Client,
		})
	})

	return req, emailToken, err
}

func newHostedErasure(col *Collection, in HostedErasureInput, days int) *Record {
	req := NewRecord(col)
	req.Id = GenerateDefaultRandomId() // the sealed tokens are bound to it
	req.Set("type", DataRequestTypeErase)
	req.Set("collectionRef", in.Subject.Collection().Id)
	req.Set("recordRef", in.Subject.Id)
	req.Set("requestedByCollection", in.Subject.Collection().Id)
	req.Set("requestedBy", in.Subject.Id)
	req.Set("selfService", true)
	req.Set("dueAt", types.NowDateTime().Add(dataRequestDueDays*24*time.Hour))

	if in.StatusToken != "" {
		req.Set("statusHash", erasureHash(in.StatusToken))
	}

	meta := map[string]any{"mode": ErasureModeSelf, "graceDays": days, "proof": in.Proof}
	if in.Provider != "" {
		meta["provider"] = in.Provider
	}

	if in.Client != "" {
		meta["client"] = in.Client
	}

	req.Set("meta", meta)

	return req
}

// sendErasureConfirmation emails the link. A request nobody could be told
// about is cancelled.
func sendErasureConfirmation(app App, ctx context.Context, req, subject *Record, token string, days int) error {
	notice := &ErasureNotice{
		Kind: "confirm", Recipient: subject, Subject: subject,
		Token: token, Expires: req.GetDateTime("tokenExpires").Time(), GraceDays: days,
	}

	if ErasureNotifier != nil && ErasureNotifier(app, notice) == nil {
		return nil
	}

	req.Set("state", DataRequestStateCancelled)
	req.Set("tokenHash", "")
	req.Set("error", "the confirmation email could not be sent")
	req.Set("cancelledAt", types.NowDateTime())
	dropErasureTokens(app, req)

	if err := app.WithContext(ctx).SaveNoValidate(req); err != nil {
		app.Logger().Error("Failed to cancel an erasure request whose email failed", "request", req.Id, "error", err)
	}

	return erasureErr(http.StatusServiceUnavailable, ErasureCodeMail, "The confirmation email could not be sent. Try again later.")
}

// HostedErasureState is what the holder of a status token may know.
type HostedErasureState struct {
	Status string

	// Code explains ErasureStatusFailed.
	Code string

	// At is when it was deleted, or when it will be (ErasureStatusScheduled).
	At time.Time
}

// HostedErasureStatus returns the state of the request the token belongs to,
// or nil when there is none.
func HostedErasureStatus(app App, statusToken string) (*HostedErasureState, error) {
	if len(statusToken) < 20 || !ErasureAvailable(app) {
		return nil, nil
	}

	var reqs []*Record

	err := app.RecordQuery(CollectionNameDataRequests).
		AndWhere(dbx.HashExp{"type": DataRequestTypeErase, "statusHash": erasureHash(statusToken)}).
		Limit(1).
		All(&reqs)
	if err != nil || len(reqs) == 0 {
		return nil, err
	}

	return HostedErasureStateOf(app, reqs[0]), nil
}

// HostedErasureStateOf is the state of a request without a word about what was
// kept or why.
func HostedErasureStateOf(app App, req *Record) *HostedErasureState {
	switch req.GetString("state") {
	case DataRequestStateAwaitingConfirmation:
		return &HostedErasureState{Status: ErasureStatusConfirmEmail}
	case DataRequestStateGrace:
		return &HostedErasureState{Status: ErasureStatusScheduled, At: req.GetDateTime("graceUntil").Time()}
	case DataRequestStateCancelled:
		return &HostedErasureState{Status: ErasureStatusCancelled}
	case DataRequestStateExpired:
		return &HostedErasureState{Status: ErasureStatusExpired}
	case DataRequestStateFailed:
		return &HostedErasureState{Status: ErasureStatusFailed, Code: erasureFailureCode(req)}
	case DataRequestStateDone, DataRequestStatePartial:
		if erasureKeptAccount(app, req) {
			return &HostedErasureState{Status: ErasureStatusFailed, Code: ErasureCodeAccountKept}
		}

		return &HostedErasureState{Status: ErasureStatusDeleted, At: req.GetDateTime("completedAt").Time()}
	}

	return &HostedErasureState{Status: ErasureStatusProcessing}
}

func erasureFailureCode(req *Record) string {
	res := &ErasureResult{}
	_ = req.UnmarshalJSONField("result", res)

	if res.Refused != "" {
		return res.Refused
	}

	return ErasureCodeInternal
}

// erasureKeptAccount: the run ended but the sign-in still exists.
func erasureKeptAccount(app App, req *Record) bool {
	res := &ErasureResult{}
	_ = req.UnmarshalJSONField("result", res)

	name := req.GetString("collectionRef")
	if col, err := app.FindCachedCollectionByNameOrId(name); err == nil {
		name = col.Name
	}

	return slices.ContainsFunc(res.Retained, func(k ErasureRetained) bool {
		return k.Collection == name && k.Code == "legal_hold"
	})
}

// orderErasureRows puts the household rows last: other entries reach rows
// through their login (a household row's "user" is cleared when it is
// anonymized).
func orderErasureRows(rows []dataMapRow) []dataMapRow {
	ordered := slices.Clone(rows)

	slices.SortStableFunc(ordered, func(a, b dataMapRow) int {
		switch {
		case (a.Collection == CollectionNameHouseholdMembers) == (b.Collection == CollectionNameHouseholdMembers):
			return 0
		case a.Collection == CollectionNameHouseholdMembers:
			return 1
		}

		return -1
	})

	return ordered
}

func stringsToAny(s ...string) []any {
	out := make([]any, len(s))
	for i, v := range s {
		out[i] = v
	}

	return out
}
