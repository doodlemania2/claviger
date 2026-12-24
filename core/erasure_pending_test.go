package core_test

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/types"
)

// Fork-local: the waiting period of a hosted erasure: the lock, keeping the
// account, the cool-down after that, and the reminder before the end.

func erMeta(t *testing.T, r *core.Record) map[string]any {
	t.Helper()

	meta := map[string]any{}
	if err := r.UnmarshalJSONField("meta", &meta); err != nil {
		t.Fatal(err)
	}

	return meta
}

// waiting locks the account of the person for seven days.
func (w *erWorld) waiting(t *testing.T, u *core.Record) *core.Record {
	t.Helper()

	in := hostedInput(w, u)
	in.Assurance, in.Tokens, in.StatusToken = core.ErasureAssuranceKnown, nil, "status-token-of-"+u.Id+"-0123456789"

	req := w.hosted(t, in)
	if req.GetString("state") != core.DataRequestStateGrace || !core.IsBanned(w.app(), w.fresh(t, u)) {
		t.Fatalf("not locked: %s", req.GetString("state"))
	}

	return req
}

func (w *erWorld) stored(t *testing.T, req *core.Record) *core.Record {
	t.Helper()

	r, err := w.app().FindRecordById(core.CollectionNameDataRequests, req.Id)
	if err != nil {
		t.Fatal(err)
	}

	return r
}

func TestPendingErasureIsFoundAndKept(t *testing.T) {
	w := newErWorld(t)
	hostedPolicy(t, w, core.ErasurePolicy{WaitDays: 7})
	u := w.fresh(t, w.users["mix"])

	if core.PendingErasureOf(w.app(), nil) != nil || core.PendingErasureOf(w.app(), u) != nil {
		t.Fatal("a pending erasure of nobody")
	}

	req := w.waiting(t, u)

	if got := core.PendingErasureOf(w.app(), u); got == nil || got.Id != req.Id {
		t.Fatalf("found %v", got)
	}

	if other := w.fresh(t, w.users["ned"]); core.PendingErasureOf(w.app(), other) != nil || core.CancelPendingErasureForAccount(w.app(), w.ctx, other, "", false) {
		t.Fatal("the request of one person is taken for another's")
	}

	if !core.CancelPendingErasureForAccount(w.app(), w.ctx, u, "192.0.2.1", false) {
		t.Fatal("not cancelled")
	}

	if s := w.stored(t, req).GetString("state"); s != core.DataRequestStateCancelled || core.IsBanned(w.app(), w.fresh(t, u)) {
		t.Fatalf("state %s, or still locked", s)
	}

	if core.CancelPendingErasureForAccount(w.app(), w.ctx, u, "", false) {
		t.Fatal("cancelled twice")
	}

	// a request that has ended cannot be kept, with either kind of sign-in
	for _, recent := range []bool{true, false} {
		wantErasureCode(t, core.KeepPendingErasure(w.app(), w.ctx, req, u, "sign_in", "", recent), core.ErasureCodeState)
	}

	if erMeta(t, w.stored(t, req))["keptByNewSignIn"] != nil {
		t.Fatal("a refused cancellation changed the request")
	}
}

func TestPendingErasureStaysLockedWhenKeepingFails(t *testing.T) {
	w := newErWorld(t)
	hostedPolicy(t, w, core.ErasurePolicy{WaitDays: 7})
	u := w.fresh(t, w.users["mix"])
	req := w.waiting(t, u)

	id := w.app().OnRecordDelete(core.CollectionNameBans).BindFunc(func(*core.RecordEvent) error { return errors.New("disk full") })

	if core.CancelPendingErasureForAccount(w.app(), w.ctx, u, "", true) {
		t.Fatal("a failure is reported as kept")
	}

	r := w.stored(t, req)
	if r.GetString("state") != core.DataRequestStateGrace || !core.IsBanned(w.app(), w.fresh(t, u)) || erMeta(t, r)["keptByNewSignIn"] != nil {
		t.Fatalf("half cancelled: %s", r.GetString("state"))
	}

	w.app().OnRecordDelete(core.CollectionNameBans).Unbind(id)

	if !core.CancelPendingErasureForAccount(w.app(), w.ctx, u, "", true) {
		t.Fatal("the next try fails too")
	}
}

func TestPendingErasureCoolDown(t *testing.T) {
	w := newErWorld(t)
	hostedPolicy(t, w, core.ErasurePolicy{WaitDays: 7})
	u := w.fresh(t, w.users["mix"])

	plan := func(proof, provider string) core.ErasurePlan {
		return core.HostedErasurePlanFor(w.app(), u, proof, provider, core.ErasureAssuranceKnown)
	}
	waits := core.ErasurePlan{Days: 7}
	link := core.ErasurePlan{Email: true, Days: core.ErasureDefaultGraceDays, CoolDown: true}

	// a sign-in added lately may be a thief's: no cool-down, and the rest of the request stays readable
	req := w.waiting(t, u)
	core.CancelPendingErasureForAccount(w.app(), w.ctx, u, "", true)

	if m := erMeta(t, w.stored(t, req)); m["keptByNewSignIn"] != true || m["proof"] != core.ErasureProofProvider || m["provider"] != "apple" {
		t.Fatalf("meta %v", m)
	}

	if got := plan(core.ErasureProofProvider, "apple"); got != waits {
		t.Fatalf("after a new sign-in kept it: %+v", got)
	}

	req = w.waiting(t, u)
	core.CancelPendingErasureForAccount(w.app(), w.ctx, u, "", false)

	for _, c := range []struct {
		proof, provider string
		want            core.ErasurePlan
	}{
		{core.ErasureProofProvider, "apple", link},
		{core.ErasureProofProvider, "microsoft", waits},
		{core.ErasureProofPassword, "", waits},
		{core.ErasureProofPasskey, "", waits},
	} {
		if got := plan(c.proof, c.provider); got != c.want {
			t.Errorf("%s %s: %+v, want %+v", c.proof, c.provider, got, c.want)
		}
	}

	// without an address the person is told to come back, and nothing is written
	u.SetEmail("")

	if err := w.app().SaveNoValidate(u); err != nil {
		t.Fatal(err)
	}

	in := hostedInput(w, u)
	in.Assurance = core.ErasureAssuranceKnown
	before := len(w.erasures(t))
	_, err := core.RequestHostedErasure(w.app(), in)
	wantErasureCode(t, err, core.ErasureCodeKeptRecently)

	if len(w.erasures(t)) != before || core.IsBanned(w.app(), u) || core.ErasureUsableEmail(u) {
		t.Fatal("the refusal left something behind")
	}

	// it lasts a day
	if _, err := w.app().NonconcurrentDB().Update(core.CollectionNameDataRequests,
		dbx.Params{"cancelledAt": types.NowDateTime().Add(-core.ErasureCoolDown - time.Minute).String()}, dbx.HashExp{"id": req.Id}).Execute(); err != nil {
		t.Fatal(err)
	}

	if got := plan(core.ErasureProofProvider, "apple"); got != waits {
		t.Fatalf("after a day: %+v", got)
	}
}

func TestHostedErasureWaitsOnlyWhereItIsSet(t *testing.T) {
	w := newErWorld(t)
	hostedPolicy(t, w, core.ErasurePolicy{WaitDays: 7})

	if !core.HostedErasureWaits(w.app(), w.users["mix"].Collection()) || core.HostedErasureWaits(w.app(), core.NewAuthCollection("others")) {
		t.Fatal("waitDays belongs to one collection")
	}
}

// reminders collects what the notifier is asked to send, as "<id> <date>".
func reminders(t *testing.T, fail func(rec *core.Record) error) *[]string {
	t.Helper()

	sent := &[]string{}
	old := core.ErasureReminderNotifier
	core.ErasureReminderNotifier = func(_ core.App, rec *core.Record, until time.Time) error {
		*sent = append(*sent, rec.Id+" "+until.UTC().Format(time.DateOnly))

		return fail(rec)
	}

	t.Cleanup(func() { core.ErasureReminderNotifier = old })

	return sent
}

func (w *erWorld) cron(t *testing.T) {
	t.Helper()

	for _, j := range w.app().Cron().Jobs() {
		if j.Id() == "__clvErasureJob__" {
			j.Run()

			return
		}
	}

	t.Fatal("the erasure job is not registered")
}

func (w *erWorld) endsIn(t *testing.T, req *core.Record, in time.Duration, meta map[string]any) string {
	t.Helper()

	until := types.NowDateTime().Add(in)
	vals := dbx.Params{"graceUntil": until.String()}

	if meta != nil {
		all := erMeta(t, w.stored(t, req))
		for k, v := range meta {
			all[k] = v
		}

		raw, _ := json.Marshal(all)
		vals["meta"] = string(raw)
	}

	if _, err := w.app().NonconcurrentDB().Update(core.CollectionNameDataRequests, vals, dbx.HashExp{"id": req.Id}).Execute(); err != nil {
		t.Fatal(err)
	}

	return until.Time().UTC().Format(time.DateOnly)
}

func TestPendingErasureReminderIsSentOnceNearTheEnd(t *testing.T) {
	w := newErWorld(t)
	hostedPolicy(t, w, core.ErasurePolicy{WaitDays: 7})

	mix, ned := w.fresh(t, w.users["mix"]), w.fresh(t, w.users["yan"])
	sent := reminders(t, func(rec *core.Record) error {
		if rec.Id == mix.Id {
			return errors.New("the mail server is down")
		}

		return nil
	})

	first, second := w.waiting(t, mix), w.waiting(t, ned)

	w.cron(t)

	if len(*sent) != 0 {
		t.Fatalf("a week before the end: %v", *sent)
	}

	// one failed email does not keep the next person from theirs
	want := []string{mix.Id + " " + w.endsIn(t, first, 47*time.Hour, nil), ned.Id + " " + w.endsIn(t, second, 30*time.Hour, nil)}

	w.cron(t)
	w.cron(t)

	slices.Sort(want)
	slices.Sort(*sent)

	if !slices.Equal(*sent, want) {
		t.Fatalf("sent %v, want %v", *sent, want)
	}

	r := w.stored(t, second)
	if m := erMeta(t, r); m["reminded"] != true || m["proof"] != core.ErasureProofProvider || r.GetString("state") != core.DataRequestStateGrace {
		t.Fatalf("state %s, meta %v", r.GetString("state"), m)
	}

	// the lock can still be lifted: the mark that says so survived
	if !core.CancelPendingErasureForAccount(w.app(), w.ctx, ned, "", false) || core.IsBanned(w.app(), w.fresh(t, ned)) {
		t.Fatal("the reminder broke keeping the account")
	}
}

func TestPendingErasureReminderIsNotForEveryone(t *testing.T) {
	for name, prepare := range map[string]func(w *erWorld, t *testing.T, u, req *core.Record){
		"announced only days ago": func(w *erWorld, t *testing.T, _, req *core.Record) {
			w.endsIn(t, req, 30*time.Hour, map[string]any{"graceDays": 2})
		},
		"not started on the page": func(w *erWorld, t *testing.T, _, req *core.Record) {
			w.endsIn(t, req, 30*time.Hour, map[string]any{"proof": nil})
		},
		"no address": func(w *erWorld, t *testing.T, u, req *core.Record) {
			w.endsIn(t, req, 30*time.Hour, nil)
			u.SetEmail("")

			if err := w.app().SaveNoValidate(u); err != nil {
				t.Fatal(err)
			}
		},
		"kept": func(w *erWorld, t *testing.T, u, req *core.Record) {
			w.endsIn(t, req, 30*time.Hour, nil)
			core.CancelPendingErasureForAccount(w.app(), w.ctx, u, "", false)
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newErWorld(t)
			hostedPolicy(t, w, core.ErasurePolicy{WaitDays: 7})
			sent := reminders(t, func(*core.Record) error { return nil })

			u := w.fresh(t, w.users["mix"])
			req := w.waiting(t, u)
			prepare(w, t, w.fresh(t, u), req)
			w.cron(t)

			if len(*sent) != 0 || erMeta(t, w.stored(t, req))["reminded"] != nil {
				t.Fatalf("sent %v", *sent)
			}
		})
	}
}

func TestHostedErasureWhoseEmailFailsIsCancelled(t *testing.T) {
	w := newErWorld(t)
	newFakeAppleRevoke(t, w)
	hostedKEK(t, w, true)

	core.ErasureNotifier = func(core.App, *core.ErasureNotice) error { return errors.New("the mail server is down") } // newErWorld restores it

	in := hostedInput(w, w.fresh(t, w.users["mix"]))
	in.Ctx = nil
	_, err := core.RequestHostedErasure(w.app(), in)
	wantErasureCode(t, err, core.ErasureCodeMail)

	rows := w.erasures(t)
	if len(rows) != 1 || rows[0].GetString("state") != core.DataRequestStateCancelled || rows[0].GetString("providerTokens") != "" || rows[0].GetString("tokenHash") != "" {
		t.Fatalf("%d requests: %v", len(rows), rows)
	}

	// so the person can try again
	if err := core.CheckErasure(w.app(), w.fresh(t, w.users["mix"])); err != nil {
		t.Fatal(err)
	}
}

func TestHostedErasureWithoutAWorkingNoticeStillLocks(t *testing.T) {
	w := newErWorld(t)
	hostedPolicy(t, w, core.ErasurePolicy{WaitDays: 7})

	core.ErasureNotifier = func(core.App, *core.ErasureNotice) error { return errors.New("the mail server is down") }

	w.waiting(t, w.fresh(t, w.users["mix"]))
}

func TestHostedErasureStateSaysNoMoreThanItMust(t *testing.T) {
	w := newErWorld(t)
	u := w.users["mix"]

	refused, _ := json.Marshal(core.ErasureResult{Refused: core.ErasureCodeLastGuardian})

	for name, c := range map[string]struct {
		vals map[string]any
		want string
	}{
		"queued":  {map[string]any{"state": core.DataRequestStateQueued}, core.ErasureStatusProcessing},
		"running": {map[string]any{"state": core.DataRequestStateRunning}, core.ErasureStatusProcessing},
		"expired": {map[string]any{"state": core.DataRequestStateExpired}, core.ErasureStatusExpired},
		"refused": {map[string]any{"state": core.DataRequestStateFailed, "result": string(refused)}, "failed:last_guardian"},
		"crashed": {map[string]any{"state": core.DataRequestStateFailed, "error": "the disk /data is full"}, "failed:" + core.ErasureCodeInternal},
		"failed, but the account is gone": {
			map[string]any{"state": core.DataRequestStateFailed, "recordRef": "gonegonegonegon"}, core.ErasureStatusDeleted,
		},
	} {
		vals := map[string]any{"type": core.DataRequestTypeErase, "collectionRef": u.Collection().Id, "recordRef": u.Id}
		for k, v := range c.vals {
			vals[k] = v
		}

		st := core.HostedErasureStateOf(w.app(), w.seed(t, core.CollectionNameDataRequests, vals))
		if got := strings.TrimSuffix(st.Status+":"+st.Code, ":"); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}

	for _, token := range []string{"", "short", hostedStatusToken} {
		if st, err := core.HostedErasureStatus(w.app(), token); st != nil || err != nil {
			t.Errorf("the token %q has the state %+v %v", token, st, err)
		}
	}
}

// The tokens on a request are for that request and need its key.
func TestHostedErasureTokensOpenOnlyWhereTheyBelong(t *testing.T) {
	w := newErWorld(t)
	newFakeAppleRevoke(t, w)
	hostedKEK(t, w, true)

	req := w.hosted(t, hostedInput(w, w.fresh(t, w.users["mix"])))
	sealed := req.GetString("providerTokens")

	if !core.ErasureTokensReadable(w.app(), req) {
		t.Fatal("they do not open at all")
	}

	parts := map[string]any{}
	if err := json.Unmarshal([]byte(sealed), &parts); err != nil {
		t.Fatal(err)
	}

	changed := func(key string, v any) string {
		all := map[string]any{}
		for k, old := range parts {
			all[k] = old
		}

		all[key] = v
		raw, _ := json.Marshal(all)

		return string(raw)
	}

	other := w.seed(t, core.CollectionNameDataRequests, map[string]any{"type": core.DataRequestTypeErase, "state": core.DataRequestStateGrace})

	for name, raw := range map[string]string{
		"of another request": sealed, "cut off": changed("data", "AAAA"), "another key": changed("wrapped", "AAAA"),
		"not JSON": "{", "none": "", "kept in memory before a restart": `{"memory":true}`,
	} {
		other.Set("providerTokens", raw)

		if core.ErasureTokensReadable(w.app(), other) {
			t.Errorf("%s: they open", name)
		}
	}

	hostedKEK(t, w, false)
	t.Setenv("PB_ENCRYPTION_KEY", "")

	if core.ErasureTokensReadable(w.app(), req) {
		t.Fatal("they open without the key")
	}
}

func TestErasureRevocableProviders(t *testing.T) {
	for name, want := range map[string]bool{"apple": true, "google": false, "microsoft": false, "sso:connection": false, "": false} {
		if got := core.ErasureRevocable(name); got != want {
			t.Errorf("%q: %v", name, got)
		}
	}
}
