package apis

import (
	"net/http"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/router"
)

// Fork-local (Claviger #86, 86-6 stage 2): the author vault for sealed
// pastoral notes. See docs/pastoral-notes.md, "The author vault".
//
//	GET /api/pastoral-vault?org=<id|slug>    the caller's own wrapped keys and where the notes live; 404 when the org has not opted in (and the caller has no vault)
//	PUT /api/pastoral-vault                  {org, recoveryWrap, prfWrap?, prfCredentialId?, expect?}; enroll (no expect, 409 when a row exists) or replace (expect = the status version, 409 when stale) the caller's own slots; fresh passkey
//
// The server only ever stores and returns ciphertext: the wrapped vault key,
// sealed in the browser under the recovery key and under a passkey's PRF
// output, neither of which reaches the server. Nobody can address another
// person's row. API keys are refused.
func bindPastoralVaultApi(rg *router.RouterGroup[*core.RequestEvent]) {
	v := rg.Group("/pastoral-vault").Bind(RequireAuth(), pastoralNoAPIKey())
	v.GET("", pastoralVaultGet)
	v.PUT("", pastoralVaultPut).Bind(RequireFreshPasskey(webauthnStepUpMaxAge))
}

func vaultStatusJSON(st *core.VaultStatus) map[string]any {
	return map[string]any{
		"org": st.Org, "enabled": st.Enabled, "enrolled": st.Enrolled, "keyId": st.KeyId, "version": st.Version,
		"collection": st.Collection, "collectionId": st.CollectionId,
		"recoveryWrap": st.RecoveryWrap, "prfWrap": st.PRFWrap, "prfCredentialId": st.PRFCredentialId,
		// false after staff-vouched recovery removed the passkey: unlock with the recovery key, then add a passkey again
		"prfCredentialPresent": st.PRFCredentialPresent,
		"credentialIds":        st.CredentialIds,
		"plaintextMax":         core.VaultPlaintextMax,
	}
}

func pastoralVaultGet(e *core.RequestEvent) error {
	st, err := core.PastoralVaultStatus(e.App, e.Auth, e.Request.URL.Query().Get("org"))
	if err != nil {
		return orgHTTP(e, err)
	}

	return e.JSON(http.StatusOK, vaultStatusJSON(st))
}

type pastoralVaultBody struct {
	Org             string `json:"org" form:"org"`
	RecoveryWrap    string `json:"recoveryWrap" form:"recoveryWrap"`
	PRFWrap         string `json:"prfWrap" form:"prfWrap"`
	PRFCredentialId string `json:"prfCredentialId" form:"prfCredentialId"`
	Expect          string `json:"expect" form:"expect"`
}

func pastoralVaultPut(e *core.RequestEvent) error {
	var body pastoralVaultBody
	if err := e.BindBody(&body); err != nil {
		return e.BadRequestError("Failed to read the request data.", err)
	}

	_, created, err := core.SaveVaultKey(e.App, auditContext(e), e.Auth, core.VaultKeyInput{
		Org: body.Org, RecoveryWrap: body.RecoveryWrap, PRFWrap: body.PRFWrap, PRFCredentialId: body.PRFCredentialId, Expect: body.Expect,
	})
	if err != nil {
		return orgHTTP(e, err)
	}

	st, err := core.PastoralVaultStatus(e.App, e.Auth, body.Org)
	if err != nil {
		return orgHTTP(e, err)
	}

	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}

	return e.JSON(status, vaultStatusJSON(st))
}

// pastoralVaultHoldInfo tells the owner who reviews a held note that it is a
// vault note: the export can only carry its ciphertext.
func pastoralVaultHoldInfo(out map[string]any, note *core.Record) {
	if !core.IsVaultNote(note) {
		return
	}

	out["vault"] = true
	out["vaultInstructions"] = "This is a vault note. It is encrypted in its author's browser and the server cannot read it. " +
		"Releasing it puts only the ciphertext in the person's export. To give the text itself, ask the author to open it on the vault page and share it."
}
