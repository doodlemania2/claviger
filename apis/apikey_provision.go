package apis

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strings"

	validation "ganigeorgiev.com/pocketbase/ozzo-validation/v4"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/forms"
	"github.com/doodlemania2/claviger/tools/hook"
)

// Fork-local (Claviger #141): the provisioning scope of an API key.
//
// A backend that signs people up on its own (creating the account of a child, a
// guest or an employee and choosing the first password or PIN) used to need a
// superuser token, because a key may never write an auth collection. The scope
// "provision:<auth collection>" opens exactly two requests on that collection
// and nothing else:
//
//	POST  /api/collections/{c}/records        create a record
//	PATCH /api/collections/{c}/records/{id}   body with only password and passwordConfirm
//
// "manage:<auth collection>" is the narrower companion: PATCH with only an
// email, and DELETE of a record. A changed email clears verified, rotates the
// token key and removes the OAuth2 links (bindKeyEmailChange). It does not
// include a password or anything else.
//
// Not allowed even with the scope: changing an email, `verified` or the token
// key, deleting, a multipart body (so the whole body can be checked here), and
// the superusers collection. The key reads nothing it has no read scope for.
// The collection's rules still run as the key's owner afterwards, so give the
// owner an account those rules allow (a superuser owner bypasses them, which is
// fine: the scope is what bounds the key).

const apiKeyProvisionMaxBody = 1 << 20

// create may set any field except these.
var apiKeyProvisionDeniedCreateFields = []string{"verified", "tokenKey", "id"}

func enforceKeyProvisioning(e *core.RequestEvent, key *core.APIKeyInfo, collection *core.Collection, hasRecordId bool) error {
	return enforceKeyAuthWrite(e, key, collection, e.Request.Method, hasRecordId, func() (map[string]json.RawMessage, bool) {
		return readKeyJSONBody(e)
	})
}

// enforceKeyAuthWrite is the one decision about a write to an auth collection
// with a key. body is read only when the method alone does not decide.
func enforceKeyAuthWrite(e *core.RequestEvent, key *core.APIKeyInfo, collection *core.Collection, method string, hasRecordId bool,
	body func() (map[string]json.RawMessage, bool),
) error {
	switch {
	case method == http.MethodDelete && hasRecordId:
		// manage:<collection>: delete a record
		if !key.CanManage(collection.Name) {
			return apiKeyForbidden(e)
		}

		return nil
	case method == http.MethodPost && !hasRecordId && key.CanProvision(collection.Name):
	case method == http.MethodPatch && hasRecordId:
	default:
		return apiKeyForbidden(e)
	}

	fields, ok := body()
	if !ok {
		return apiKeyForbidden(e)
	}

	return enforceKeyFields(e, key, collection, method, fields)
}

// enforceKeyFields checks the submitted fields of a create or an update.
func enforceKeyFields(e *core.RequestEvent, key *core.APIKeyInfo, collection *core.Collection, method string, fields map[string]json.RawMessage) error {
	if method == http.MethodPatch {
		return enforceKeyPatch(e, key, collection, fields)
	}

	for _, denied := range apiKeyProvisionDeniedCreateFields {
		if _, found := fields[denied]; found {
			return apiKeyForbidden(e)
		}
	}

	return nil
}

// enforceKeyBatchWrite applies the rule for auth collections to a batch
// sub-request, which never passes enforceAPIKeyScopes: a "*" key opens the batch
// route, not the accounts. Call it after prepareInternalAction, which resolves
// an upsert to a create or an update.
func enforceKeyBatchWrite(app core.App, base *core.RequestEvent, ir *core.InternalRequest, params map[string]string) error {
	key := APIKeyFromRequest(base)
	if key == nil {
		return nil
	}

	collection, err := app.FindCachedCollectionByNameOrId(params["collection"])
	if err != nil || !collection.IsAuth() {
		return nil // the handler answers for an unknown collection
	}

	return enforceKeyAuthWrite(base, key, collection, strings.ToUpper(ir.Method), params["id"] != "", func() (map[string]json.RawMessage, bool) {
		fields := make(map[string]json.RawMessage, len(ir.Body))

		for name, v := range ir.Body {
			raw, err := json.Marshal(v)
			if err != nil {
				return nil, false
			}

			fields[name] = raw
		}

		return fields, true
	})
}

// enforceKeyPatch allows exactly three bodies: {password, passwordConfirm}
// (provision scope), {email} (manage scope) and {<phoneField>} (phone scope).
func enforceKeyPatch(e *core.RequestEvent, key *core.APIKeyInfo, collection *core.Collection, fields map[string]json.RawMessage) error {
	name := collection.Name

	if (key.CanProvision(name) && keyPasswordBody(fields)) ||
		(key.CanManage(name) && keyOnlyFields(fields, core.FieldNameEmail) && nonEmptyJSONString(fields[core.FieldNameEmail])) ||
		(key.CanSetPhone(name) && keyOwnerMayChangePhone(e) && keyPhoneBody(collection, fields)) {
		return nil
	}

	return apiKeyForbidden(e)
}

// keyOnlyFields reports whether fields holds exactly the named fields.
func keyOnlyFields(fields map[string]json.RawMessage, names ...string) bool {
	if len(fields) != len(names) {
		return false
	}
	for _, n := range names {
		if _, ok := fields[n]; !ok {
			return false
		}
	}

	return true
}

func keyPasswordBody(fields map[string]json.RawMessage) bool {
	return (keyOnlyFields(fields, core.FieldNamePassword) || keyOnlyFields(fields, core.FieldNamePassword, core.FieldNamePassword+"Confirm")) &&
		string(fields[core.FieldNamePassword]) != "null"
}

// keyPhoneBody reports whether the body is the collection's phone field alone,
// with a non-empty string.
func keyPhoneBody(collection *core.Collection, fields map[string]json.RawMessage) bool {
	field := phoneKeyField(collection)

	return field != "" && keyOnlyFields(fields, field) && nonEmptyJSONString(fields[field])
}

// nonEmptyJSONString reports whether raw is a JSON string with something in it.
func nonEmptyJSONString(raw json.RawMessage) bool {
	var v string

	return json.Unmarshal(raw, &v) == nil && strings.TrimSpace(v) != ""
}

// phoneKeyField is the phone field a phone key may write: the smsOtp
// phoneField of a collection that has the text-message sign-in on. Empty
// means the collection has none, so the scope opens nothing on it.
func phoneKeyField(collection *core.Collection) string {
	if c := collection.SMSOTP; c.Enabled {
		return c.PhoneField
	}

	return ""
}

// bindKeyEmailChange makes an email change made with a manage key safe: the
// record is no longer verified, its token key is rotated (every token it holds
// stops working) and its OAuth2 links are removed, so the new address has to be
// proven again and the previous linked account cannot sign in as it.
func bindKeyEmailChange(app core.App) {
	app.OnRecordUpdateRequest().Bind(&hook.Handler[*core.RecordRequestEvent]{
		Id:       "__clvKeyEmailChange__",
		Priority: -1000,
		Func: func(e *core.RecordRequestEvent) error {
			if APIKeyFromRequest(e.RequestEvent) == nil || !e.Collection.IsAuth() ||
				e.Record.Email() == e.Record.Original().Email() {
				return e.Next()
			}

			e.Record.SetVerified(false)
			e.Record.RefreshTokenKey()

			if err := e.Next(); err != nil {
				return err
			}

			links, err := e.App.FindAllExternalAuthsByRecord(e.Record)
			if err != nil {
				return err
			}
			for _, l := range links {
				if err := e.App.Delete(l); err != nil {
					return err
				}
			}

			return nil
		},
	})
}

// grantKeyPhoneChange lets the update form change a locked phone number when
// the request was made with a "phone:<collection>" key. enforceKeyPatch has
// already refused every body but the phone field, so the grant is about the
// number only; nothing a client sends can ask for it.
func grantKeyPhoneChange(e *core.RequestEvent, form *forms.RecordUpsert, collection *core.Collection, data map[string]any) {
	if key := APIKeyFromRequest(e); key != nil && key.CanSetPhone(collection.Name) && keyOwnerMayChangePhone(e) &&
		keyPhoneData(collection, data) {
		form.GrantPhoneChange()
		e.Set(requestEventKeyPhoneKey, true)
	}
}

// requestEventKeyPhoneKey marks a request that was made with a phone key and
// carries nothing but the phone field: its answer is 204 (bindKeyPhoneChange).
const requestEventKeyPhoneKey = "__clavigerPhoneKeyRequest"

// noBodyResponse swallows whatever the handler writes; the status and the body
// of a phone-key request are written once, by bindKeyPhoneChange.
type noBodyResponse struct{ http.ResponseWriter }

func (noBodyResponse) Write(b []byte) (int, error) { return len(b), nil }
func (noBodyResponse) WriteHeader(int)             {}

// keyPhoneData is keyPhoneBody for the data of a request that did not pass
// enforceKeyPatch (a batch sub-request): the phone field alone, non-empty.
func keyPhoneData(collection *core.Collection, data map[string]any) bool {
	field := phoneKeyField(collection)
	v, _ := data[field].(string)

	return field != "" && len(data) == 1 && strings.TrimSpace(v) != ""
}

// keyOwnerMayChangePhone is the second use-time check of core.APIKeyOwnerMayHoldRestrictedScopes (AuthenticateAPIKey already drops the scope):
// a key made before the rule, or by hand, is refused too.
func keyOwnerMayChangePhone(e *core.RequestEvent) bool {
	return core.APIKeyOwnerMayHoldRestrictedScopes(e.Auth)
}

// bindKeyPhoneChange makes a number change made with a phone key safe: the
// number must be one a sign-in could find (strict E.164 in an allowed region),
// and the token key is rotated so every token the account holds stops working.
// The new number is not trusted: the verified flag goes false (model hook
// registerSMSOTPHooks) and only a code sent to it makes it true again. The
// update is audited as any other, with the key id in the entry's meta. The
// answer is 204 with no body.
func bindKeyPhoneChange(app core.App) {
	app.OnRecordUpdateRequest().Bind(&hook.Handler[*core.RecordRequestEvent]{
		Id:       "__clvKeyPhoneChange__",
		Priority: -1000,
		Func: func(e *core.RecordRequestEvent) error {
			if marked, _ := e.Get(requestEventKeyPhoneKey).(bool); marked {
				return answerKeyPhoneChange(e)
			}

			return e.Next()
		},
	})
}

// answerKeyPhoneChange runs the update of a phone-key request and answers 204
// with no body: the record, its expansions and its fields are not returned.
func answerKeyPhoneChange(e *core.RecordRequestEvent) error {
	original := e.Response
	e.Response = noBodyResponse{original}

	err := changeKeyPhone(e)

	e.Response = original
	if err != nil {
		return err
	}

	return e.NoContent(http.StatusNoContent)
}

// changeKeyPhone validates the number and rotates the token key, then runs the update.
func changeKeyPhone(e *core.RecordRequestEvent) error {
	field := phoneKeyField(e.Collection)
	if e.Record.GetString(field) == e.Record.Original().GetString(field) {
		return e.Next()
	}

	number := e.Record.GetString(field)
	if core.NormalizePhone(number) != number || !e.Collection.SMSOTP.AllowsRegion(core.PhoneRegionOf(number)) {
		return e.BadRequestError("Failed to update record.", validation.Errors{
			field: validation.NewError("validation_invalid_phone", "Must be a valid phone number in an allowed region."),
		})
	}

	e.Record.RefreshTokenKey()

	return e.Next()
}

// readKeyJSONBody reads a JSON object body and puts the bytes back for the handler.
func readKeyJSONBody(e *core.RequestEvent) (map[string]json.RawMessage, bool) {
	if mt, _, err := mime.ParseMediaType(e.Request.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		return nil, false
	}

	raw, err := io.ReadAll(io.LimitReader(e.Request.Body, apiKeyProvisionMaxBody+1))
	if err != nil || len(raw) > apiKeyProvisionMaxBody {
		return nil, false
	}
	e.Request.Body = io.NopCloser(bytes.NewReader(raw))

	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, false
	}

	return fields, true
}
