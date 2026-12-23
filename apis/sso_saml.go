package apis

import (
	"net/http"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/sso"
)

// Fork-local (Claviger #92): the SAML routes of inbound single sign-on (SP
// metadata, key rotation) and the "test connection" action.

func ssoConnectionsTest(e *core.RequestEvent) error {
	org, _, err := ssoManager(e)
	if err != nil {
		return err
	}

	rec, err := ssoFindConnection(e, org)
	if err != nil {
		return err
	}

	if rec.GetString("type") == core.SSOTypeSAML {
		conn, err := sso.LoadConnection(e.App, rec)
		if err != nil {
			return e.BadRequestError(err.Error(), nil)
		}

		if err := sso.TestSAML(e.Request.Context(), conn); err != nil {
			return e.JSON(http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		}

		return e.JSON(http.StatusOK, map[string]any{"ok": true, "notices": sso.SAMLNotices(e.Request.Context(), conn)})
	}

	if rec.GetString("type") != core.SSOTypeOIDC {
		return e.BadRequestError("This connection type has no test.", nil)
	}

	if err := sso.Discover(e.Request.Context(), rec.GetString("issuer")); err != nil {
		return e.JSON(http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
	}

	return e.JSON(http.StatusOK, map[string]any{"ok": true})
}

// ssoSAMLMetadata serves the SP metadata of a SAML connection: the entity id
// and the assertion consumer service the identity provider is configured with.
// It holds nothing secret and is served whether or not the connection is
// enabled yet, so it can be given to the identity provider first.
func ssoSAMLMetadata(e *core.RequestEvent) error {
	rec, err := e.App.FindRecordById(core.CollectionNameSSOConnections, e.Request.PathValue("connection"))
	if err != nil || rec.GetString("type") != core.SSOTypeSAML {
		return e.NotFoundError("Connection not found.", nil)
	}

	conn, err := sso.LoadConnection(e.App, rec)
	if err != nil {
		return e.InternalServerError("", err)
	}

	data, err := sso.SAMLServiceProviderMetadata(conn, ssoCallbackURL(e))
	if err != nil {
		return e.InternalServerError("", err)
	}

	e.Response.Header().Set("Content-Type", "application/samlmetadata+xml; charset=utf-8")

	_, err = e.Response.Write(data)

	return err
}

func ssoSAMLKeysList(e *core.RequestEvent) error {
	org, _, err := ssoManager(e)
	if err != nil {
		return err
	}

	rec, err := ssoFindConnection(e, org)
	if err != nil {
		return err
	}

	keys, err := sso.SAMLKeys(e.App, rec)
	if err != nil {
		return e.InternalServerError("", err)
	}

	return e.JSON(http.StatusOK, map[string]any{"items": keys})
}

func ssoSAMLKeysChange(e *core.RequestEvent) error {
	org, _, err := ssoManager(e)
	if err != nil {
		return err
	}

	rec, err := ssoFindConnection(e, org)
	if err != nil {
		return err
	}

	var body struct {
		Action string `json:"action"`
	}
	if err := e.BindBody(&body); err != nil {
		return e.BadRequestError("Failed to read the request data.", err)
	}

	keys, err := sso.ChangeSAMLKeys(e.App, auditContext(e), rec.Id, body.Action)
	if err != nil {
		return ssoErr(e, err)
	}

	return e.JSON(http.StatusOK, map[string]any{"items": keys})
}
