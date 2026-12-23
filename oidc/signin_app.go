package oidc

import (
	"database/sql"
	"errors"
	"log/slog"
	"net/http"

	"github.com/doodlemania2/claviger/apis"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/dialect"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

// Fork-local: what the claviger.signins counter needs from the hosted pages
// (docs/telemetry.md).

// errStorage marks a lookup that failed because the database could not answer,
// as opposed to one that found nothing.
var errStorage = errors.New("the database could not be read")

// storageFault is an [errStorage] that keeps the cause for the log. Its text is
// safe to send: the OpenID Connect library prints errors into its answers.
type storageFault struct{ cause error }

func (f storageFault) Error() string        { return errStorage.Error() }
func (f storageFault) Unwrap() []error      { return []error{errStorage, f.cause} }
func (f storageFault) LogValue() slog.Value { return slog.StringValue(f.cause.Error()) }

// notFound returns none for a lookup without a result, and a server_error that
// is an [errStorage] for any other failure. A nil err stays nil.
func notFound(err, none error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, sql.ErrNoRows), dialect.IsBadInput(err):
		return none
	}

	return oidc.ErrServerError().WithParent(storageFault{cause: err})
}

// faultStatus is the status of a refusal: 500 when its cause is our own fault.
func faultStatus(err error, status int) int {
	if errors.Is(err, errStorage) {
		return http.StatusInternalServerError
	}

	return status
}

// signInClient returns the client id behind the reference a hosted sign-in
// page works for (its data-request: an authorize request or a device
// authorization), for the claviger.signins counter. "" when there is none.
func (m *module) signInClient(ref string) string {
	if req, err := m.store.requestByID(ref); err == nil {
		return req.row.ClientId
	}

	if row, err := m.store.deviceByRef(ref); err == nil {
		return row.ClientId
	}

	return ""
}

// countedFinish wraps the finish step of the hosted sign-in page, where its
// sign-in is counted. ref reads the reference the way next does.
func countedFinish[T any](next func(e *core.RequestEvent) error, ref func(T) string) func(e *core.RequestEvent) error {
	return func(e *core.RequestEvent) error {
		var body T
		if err := e.BindBody(&body); err == nil {
			apis.BeginSignInFinish(e, ref(body))
		}

		return next(e)
	}
}

// countOnce takes the mark of a finish back when the page already finished its
// request, which now waits for the person's consent.
func countOnce(e *core.RequestEvent, req *authRequest) {
	if req.row.Status == statusAuthenticated {
		apis.DropSignIn(e)
	}
}

// orgAllows is orgBoundOK for the signed-in account. That refusal is correct for
// someone who is not a member, so it is not counted.
func (m *module) orgAllows(e *core.RequestEvent, client *Client) error {
	err := m.store.orgBoundOK(client, e.Auth)
	if errors.Is(err, errNotOrgMember) {
		apis.DropSignIn(e)
	}

	return err
}
