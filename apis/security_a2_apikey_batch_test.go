package apis_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
)

// Security audit 2, A2-4: what an API key may not do to an auth collection on
// the record routes it may not do in a batch either ("*" opens /api/batch).
func TestA2APIKeyCannotWriteAuthRecordsInABatch(t *testing.T) {
	t.Parallel()

	env := newAPIKeyEnv(t)
	env.app.Settings().Batch.Enabled = true
	if err := env.app.Save(env.app.Settings()); err != nil {
		t.Fatal(err)
	}

	superAll, _ := env.mint("_superusers", akSuperuserId, "*")
	userAll, _ := env.mint("users", akUserId, "*")
	provision, _ := env.mint("_superusers", akSuperuserId, "*", "provision:users")

	account := `"email":"a2-new@example.com","password":"1234567890","passwordConfirm":"1234567890"`
	batch := func(method, url, body string) string {
		return `{"requests":[{"method":"` + method + `","url":"` + url + `","body":{` + body + `}}]}`
	}
	user := "/api/collections/users/records/" + akUserId

	for name, c := range map[string]struct{ key, body string }{
		"create a superuser":      {superAll, batch("POST", "/api/collections/_superusers/records", account)},
		"upsert a superuser":      {superAll, batch("PUT", "/api/collections/_superusers/records", account)},
		"set a password":          {superAll, batch("PATCH", user, `"password":"1234567890","passwordConfirm":"1234567890"`)},
		"upsert an account":       {superAll, batch("PUT", "/api/collections/users/records", `"id":"`+akUserId+`","verified":false`)},
		"delete an account":       {superAll, batch("DELETE", user, "")},
		"own record, user key":    {userAll, batch("PATCH", user, `"name":"changed"`)},
		"own record, collection":  {userAll, batch("PATCH", "/api/collections/_pb_users_auth_/records/"+akUserId, `"name":"changed"`)},
		"delete own, user key":    {userAll, batch("DELETE", user, "")},
		"provision sets verified": {provision, batch("POST", "/api/collections/users/records", account+`,"verified":true`)},
	} {
		if status, body := env.do(http.MethodPost, "/api/batch", c.body, c.key); status == http.StatusOK {
			t.Errorf("%s: a key did it through a batch: %s", name, body)
		}
	}

	if _, err := env.app.FindAuthRecordByEmail(core.CollectionNameSuperusers, "a2-new@example.com"); err == nil {
		t.Error("the key left a new superuser behind, which outlives the key")
	}

	// what the direct routes allow stays allowed
	if status, body := env.do(http.MethodPost, "/api/batch", batch("POST", "/api/collections/users/records", account), provision); status != http.StatusOK {
		t.Errorf("provision key: %d %s", status, body)
	}
	if status, body := env.do(http.MethodPost, "/api/batch", batch("POST", "/api/collections/demo2/records", `"title":"a2"`), userAll); status != http.StatusOK || !strings.Contains(body, "a2") {
		t.Errorf("ordinary collection: %d %s", status, body)
	}
}
