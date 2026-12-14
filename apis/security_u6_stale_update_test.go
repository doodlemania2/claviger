package apis_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/hook"
)

// TDP-1047 U6: a pre-creator's update that loaded the account before the
// number's owner took it over must not write its old password hash, token key
// and email back after the takeover committed (a lost update the proof row
// would then make permanent).
func TestSMSOTPStaleOwnerUpdateCannotUndoTheTakeover(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false)
	own := "id = @request.auth.id"
	env.col.PasswordAuth.Enabled = true
	env.col.UpdateRule = &own
	if err := env.app.Save(env.col); err != nil {
		t.Fatal(err)
	}

	r := env.addBidderWithEmail("+12125550114", "attacker@example.test")
	token, err := r.NewAuthToken()
	if err != nil {
		t.Fatal(err)
	}

	// the attacker's PATCH stops after the record is loaded, until the takeover
	loaded, resume := make(chan struct{}), make(chan struct{})
	env.app.OnRecordUpdateRequest("bidders").Bind(&hook.Handler[*core.RecordRequestEvent]{
		Id: "u6StaleWindow",
		Func: func(e *core.RecordRequestEvent) error {
			close(loaded)
			<-resume
			return e.Next()
		},
		Priority: -10000,
	})

	type result struct {
		status int
		body   map[string]any
	}
	done := make(chan result, 1)
	go func() {
		status, body := env.do(http.MethodPatch, "/api/collections/bidders/records/"+r.Id,
			map[string]any{"emailVisibility": true}, token)
		done <- result{status, body}
	}()

	select {
	case <-loaded:
	case <-time.After(5 * time.Second):
		t.Fatal("the attacker's update never reached the handler")
	}

	// the owner of the number signs in by code: the takeover commits
	_, body := env.request("+12125550114")
	otpId := body["otpId"].(string)
	_, code := env.waitText(1)
	if status, b := env.verify(otpId, code); status != http.StatusOK {
		t.Fatalf("victim sign-in: %d %v", status, b)
	}

	close(resume)

	var res result
	select {
	case res = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the attacker's update never finished")
	}

	if res.status != http.StatusConflict {
		t.Fatalf("the stale update: %d %v, want 409", res.status, res.body)
	}

	fresh, _ := env.app.FindRecordById(env.col, r.Id)
	if fresh.Email() != "" || fresh.ValidatePassword("1234567890") || fresh.TokenKey() == r.TokenKey() {
		t.Fatalf("the takeover was undone: email %q", fresh.Email())
	}
}
