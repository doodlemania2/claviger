package apis_test

import (
	"net/http"
	"testing"
)

// Security audit 2, A2-7 follow-up: when the register settings cannot be read, a
// restricted entry stays hidden, in the answer and in filters.
func TestA2RestrictedEntryStaysHiddenWhenTheSettingsCannotBeRead(t *testing.T) {
	t.Parallel()

	env := newRegisterEnv(t, 1)
	id := env.finalDraft("Smith")
	if status, body := env.do(http.MethodPost, "/api/registers/baptisms/"+id+"/restrict",
		map[string]any{"reason": "Art 18 request"}, env.fresh("carol")); status != http.StatusOK {
		t.Fatalf("restrict: %d %v", status, body)
	}

	if _, err := env.app.NonconcurrentDB().NewQuery("ALTER TABLE {{_permanentCollections}} RENAME TO {{a2_gone}}").Execute(); err != nil {
		t.Fatal(err)
	}
	env.app.Store().Remove("__clvPermanentCollections__")

	list := "/api/collections/baptisms/records?filter="
	status, body := env.do(http.MethodGet, list+"surname%3D%27Smith%27", nil, env.plain("bob"))
	if n, _ := body["totalItems"].(float64); status == http.StatusOK && n != 0 {
		t.Error("the filter finds the entry by its surname")
	}

	_, body = env.do(http.MethodGet, list+"id%3D%27"+id+"%27", nil, env.plain("bob"))
	items, _ := body["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("items: %v", body)
	}
	if v, shown := items[0].(map[string]any)["surname"]; shown {
		t.Errorf("the answer shows the surname %v", v)
	}
}
