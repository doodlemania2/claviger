package apis_test

import (
	"net/http"
	"testing"
)

// Security audit 2, A2-8: the update rule of the register template looks at the
// stored row only, so staff of one org could move their own draft into the
// register of another org, where a registrar may sign it for good.
func TestA2RegisterDraftCannotMoveToAnotherOrg(t *testing.T) {
	t.Parallel()

	env := newRegisterEnv(t, 1)
	id := env.draft("Planted")
	url := "/api/collections/baptisms/records/" + id

	if status, body := env.do(http.MethodPatch, url, map[string]any{"org": orgP2}, env.plain("bob")); status == http.StatusOK {
		t.Errorf("an admin of P1 only moved a draft into the register of P2: %v", body)
	}

	if r, _ := env.app.FindRecordById("baptisms", id); r.GetString("org") != orgP1 {
		t.Errorf("the draft belongs to %s now", r.GetString("org"))
	}

	if status, body := env.do(http.MethodPatch, url, map[string]any{"org": orgP1, "surname": "Fixed"}, env.plain("bob")); status != http.StatusOK {
		t.Errorf("an ordinary edit: %d %v", status, body)
	}
}
