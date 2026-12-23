package oidc

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	validation "ganigeorgiev.com/pocketbase/ozzo-validation/v4"
	"github.com/doodlemania2/claviger/apis"
	"github.com/doodlemania2/claviger/core"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

// Account deletion for an app that holds only an access token of this provider
// (docs/specs/erasure-provider-proof.md):
//
//	POST /oidc/account-deletion/start   Authorization: Bearer <access token>
//	                                    {"return_url", "state"} -> {"url", "status_token", "expires_in"}
//	POST /oidc/account-deletion/status  {"status_token"} -> {"status", "code", "at"}
//
// The access token names the person and the client; it is no proof. The person
// proves the deletion on the page (package apis). A client can only start one
// when an operator registered its return addresses (accountDeletionUris), which
// are apart from the sign-in redirect URIs.

const accountDeletionField = "accountDeletionUris"

func (m *module) bindAccountDeletion(se *core.ServeEvent) {
	se.Router.POST(mountPath+"/account-deletion/start", m.accountDeletionStart)
	se.Router.POST(mountPath+"/account-deletion/status", m.accountDeletionStatus)
}

// validateAccountDeletionURIs adds to the client checks.
func validateAccountDeletionURIs(rec *core.Record, errs validation.Errors) {
	var uris []string
	_ = rec.UnmarshalJSONField(accountDeletionField, &uris)

	for _, u := range uris {
		if !validRedirectURI(u) {
			errs[accountDeletionField] = fieldErr("validation_invalid_redirect_uri", "Invalid account deletion return URI: "+u)

			return
		}
	}
}

func deletionError(e *core.RequestEvent, status int, code, description string) error {
	e.Response.Header().Set("Cache-Control", "no-store")

	if status == http.StatusUnauthorized {
		e.Response.Header().Set("WWW-Authenticate", `Bearer error="`+code+`"`)
	}

	return e.JSON(status, map[string]any{"error": code, "error_description": description})
}

// bearerAccount checks the access token as the userinfo endpoint does and
// returns the account and the client it was issued for.
func (m *module) bearerAccount(e *core.RequestEvent) (*core.Record, *Client, error) {
	scheme, token, ok := strings.Cut(e.Request.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return nil, nil, errors.New("no bearer token")
	}

	tokenID, subject, err := m.accessTokenID(e, strings.TrimSpace(token))
	if err != nil {
		return nil, nil, err
	}

	row, err := m.store.liveToken(tokenID)
	if err != nil {
		return nil, nil, err
	}

	if row.Subject != subject {
		return nil, nil, errors.New("the token does not match")
	}

	client, err := m.store.findClient(row.ClientId)
	if err != nil {
		return nil, nil, err
	}

	rec, err := m.store.accountOf(row.CollectionRef, row.Subject)

	return rec, client, err
}

// accessTokenID reads an opaque token, or verifies a signed one.
func (m *module) accessTokenID(e *core.RequestEvent, token string) (string, string, error) {
	if _, why := m.ready(); why != "" {
		return "", "", errors.New(why)
	}

	if plain, err := m.provider.Crypto().Decrypt(token); err == nil {
		id, subject, ok := strings.Cut(plain, ":")
		if !ok {
			return "", "", errors.New("malformed token")
		}

		return id, subject, nil
	}

	ctx := op.ContextWithIssuer(e.Request.Context(), m.issuer())

	claims, err := op.VerifyAccessToken[*oidc.AccessTokenClaims](ctx, token, m.provider.AccessTokenVerifier(ctx))
	if err != nil {
		return "", "", err
	}

	return claims.JWTID, claims.Subject, nil
}

func (m *module) accountDeletionStart(e *core.RequestEvent) error {
	rec, client, err := m.bearerAccount(e)
	if err != nil {
		return deletionError(e, http.StatusUnauthorized, "invalid_token", "The access token is not valid (any more).")
	}

	body := struct {
		ReturnURL string `json:"return_url"`
		State     string `json:"state"`
	}{}
	if err := e.BindBody(&body); err != nil {
		return deletionError(e, http.StatusBadRequest, "invalid_request", "The body must be JSON.")
	}

	if len(client.AccountDeletion) == 0 {
		return deletionError(e, http.StatusForbidden, "unauthorized_client", "This client has no registered account deletion return address.")
	}

	if !slices.Contains(client.AccountDeletion, body.ReturnURL) {
		return deletionError(e, http.StatusBadRequest, "invalid_return_url", "return_url is not registered for this client.")
	}

	started, err := apis.StartHostedErasure(e, apis.HostedErasureStart{
		Subject: rec, Client: client.ClientID, ClientName: client.Name, ReturnURL: body.ReturnURL, State: body.State,
	})

	var refusal *core.ErasureError
	if errors.As(err, &refusal) {
		return deletionError(e, refusal.Status, refusal.Code, refusal.Message)
	}

	if err != nil {
		return e.InternalServerError("", err)
	}

	e.Response.Header().Set("Cache-Control", "no-store")

	return e.JSON(http.StatusOK, map[string]any{
		"url": started.URL, "status_token": started.StatusToken, "expires_in": started.ExpiresIn,
	})
}

func (m *module) accountDeletionStatus(e *core.RequestEvent) error {
	if !apis.HostedErasureStatusLimit(e) {
		return deletionError(e, http.StatusTooManyRequests, "rate_limited", "Too many requests, please try again later.")
	}

	body := struct {
		StatusToken string `json:"status_token"`
	}{}
	if err := e.BindBody(&body); err != nil {
		return deletionError(e, http.StatusBadRequest, "invalid_request", "The body must be JSON.")
	}

	st, err := apis.HostedErasureStatus(e.App, body.StatusToken)
	if err != nil {
		return e.InternalServerError("", err)
	}

	if st == nil {
		return deletionError(e, http.StatusNotFound, "unknown_status_token", "No deletion belongs to this status token.")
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
