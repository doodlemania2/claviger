package core_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/keys"
	"github.com/doodlemania2/claviger/tools/types"
)

// Fork-local: what is left of a hosted erasure when something breaks.

func (w *erWorld) erasures(t *testing.T) []*core.Record {
	t.Helper()

	rows, err := w.app().FindAllRecords(core.CollectionNameDataRequests, dbx.HashExp{"type": core.DataRequestTypeErase})
	if err != nil {
		t.Fatal(err)
	}

	return rows
}

func TestHostedErasureIsNotLeftBehindWhenTheLockFails(t *testing.T) {
	w := newErWorld(t)
	newFakeAppleRevoke(t, w)
	hostedKEK(t, w, true)
	hostedPolicy(t, w, core.ErasurePolicy{SkipEmail: true})

	w.app().OnRecordCreate(core.CollectionNameBans).BindFunc(func(*core.RecordEvent) error {
		return errors.New("disk full")
	})

	if _, err := core.RequestHostedErasure(w.app(), hostedInput(w, w.fresh(t, w.users["mix"]))); err == nil {
		t.Fatal("the failure was not reported")
	}

	for _, r := range w.erasures(t) {
		if s := r.GetString("state"); s != core.DataRequestStateCancelled {
			t.Fatalf("the person was told it failed, but a request is %s", s)
		}
	}
}

func TestHostedErasureIsDeletedOnceTheAccountIs(t *testing.T) {
	w := newErWorld(t)
	apple := newFakeAppleRevoke(t, w)
	apple.status.Store(http.StatusServiceUnavailable)
	hostedKEK(t, w, true)
	hostedPolicy(t, w, core.ErasurePolicy{GraceDays: zero(), SkipEmail: true})

	core.SetErasureStepHook(func(_ *core.Record, step string) error {
		if step == "audit" {
			return errors.New("the log is locked")
		}

		return nil
	})
	t.Cleanup(func() { core.SetErasureStepHook(nil) })

	u := w.fresh(t, w.users["mix"])
	w.linkApple(t, u)

	req := w.hosted(t, hostedInput(w, u))
	failed := w.finish(t, req.Id)

	if failed.GetString("state") != core.DataRequestStateFailed || !core.IsErasedAccount(w.fresh(t, w.users["mix"])) {
		t.Fatalf("state %s", failed.GetString("state"))
	}

	if s := hostedStatus(t, w); s != core.ErasureStatusDeleted {
		t.Fatalf("status %q", s)
	}

	// the operator can see what is left to do
	if errs := erResult(t, failed).Errors; !slices.ContainsFunc(errs, func(s string) bool { return strings.Contains(s, "audit") }) {
		t.Fatalf("the leftover work is not named: %v", errs)
	}

	// and Apple is still tried again
	apple.status.Store(http.StatusOK)

	if _, err := core.RetryErasureRevocations(w.app(), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	if s := appleOutcome(t, w, req.Id); s != core.ErasureProviderRevoked {
		t.Fatalf("outcome %q", s)
	}
}

// An administrator can delete the account while a request is open or after it is
// over. The app that asks must hear it, or it keeps its data for good.
func TestHostedErasureStatusAfterAnAdministratorDeletedTheAccount(t *testing.T) {
	for name, tc := range map[string]struct {
		policy core.ErasurePolicy
		before string
		change func(t *testing.T, w *erWorld, req *core.Record)
	}{
		"the emailed link is open": {before: core.ErasureStatusConfirmEmail},
		"the link expired": {before: core.ErasureStatusExpired, change: func(t *testing.T, w *erWorld, req *core.Record) {
			t.Helper()
			req.Set("tokenExpires", types.NowDateTime().Add(-time.Hour))

			if err := w.app().UnsafeWithoutHooks().SaveNoValidate(req); err != nil {
				t.Fatal(err)
			}

			if n, err := core.ExpireErasureConfirmations(w.app()); err != nil || n != 1 {
				t.Fatalf("expired %d: %v", n, err)
			}
		}},
		"the waiting period runs": {policy: core.ErasurePolicy{WaitDays: 7}, before: core.ErasureStatusScheduled},
		"the person kept the account": {
			policy: core.ErasurePolicy{WaitDays: 7}, before: core.ErasureStatusCancelled,
			change: func(t *testing.T, w *erWorld, req *core.Record) {
				t.Helper()

				if err := core.CancelErasure(w.app(), w.ctx, req, nil, "test", ""); err != nil {
					t.Fatal(err)
				}
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newErWorld(t)
			hostedKEK(t, w, true)
			hostedPolicy(t, w, tc.policy)

			u := w.fresh(t, w.users["mix"])

			in := hostedInput(w, u)
			in.Assurance = core.ErasureAssuranceKnown

			req := w.hosted(t, in)
			if tc.change != nil {
				tc.change(t, w, req)
			}

			if s := hostedStatus(t, w); s != tc.before {
				t.Fatalf("status before %q, want %q", s, tc.before)
			}

			// as a plain DELETE of the record leaves it
			if _, err := w.app().NonconcurrentDB().Delete("users", dbx.HashExp{"id": u.Id}).Execute(); err != nil {
				t.Fatal(err)
			}

			if s := hostedStatus(t, w); s != core.ErasureStatusDeleted {
				t.Fatalf("status %q, want deleted", s)
			}
		})
	}
}

// keptThenAsked cancels a deletion after its waiting period began, and gives
// the person a new one that starts at once, up to the given step.
func keptThenAsked(t *testing.T, w *erWorld, stopAt string) *core.Record {
	t.Helper()
	hostedKEK(t, w, true)
	hostedPolicy(t, w, core.ErasurePolicy{WaitDays: 7})

	in := hostedInput(w, w.fresh(t, w.users["mix"]))
	in.Assurance = core.ErasureAssuranceKnown

	if err := core.CancelErasure(w.app(), w.ctx, w.hosted(t, in), nil, "test", ""); err != nil {
		t.Fatal(err)
	}

	core.SetErasureStepHook(func(_ *core.Record, step string) error {
		if step == stopAt {
			return errors.New("the disk is full")
		}

		return nil
	})
	t.Cleanup(func() { core.SetErasureStepHook(nil) })

	hostedPolicy(t, w, core.ErasurePolicy{GraceDays: zero(), SkipEmail: true})

	again := hostedInput(w, w.fresh(t, w.users["mix"]))
	again.StatusToken = strings.Repeat("n", 40)
	again.Proof = core.ErasureProofPasskey // another proof, so no cool down
	again.Provider = ""

	return w.finish(t, w.hosted(t, again).Id)
}

// A later erasure takes the person out of the earlier requests before it
// reaches the account. When it gives up in between, the account lives on, and
// the token of an earlier request must not say otherwise.
func TestHostedErasureStatusOfAnEarlierRequest(t *testing.T) {
	for name, tc := range map[string]struct {
		stopAt, state, want string
		erased              bool
	}{
		"the later one gave up before the account": {"subject", core.DataRequestStateFailed, core.ErasureStatusCancelled, false},
		"the later one gave up after the account":  {"audit", core.DataRequestStateFailed, core.ErasureStatusDeleted, true},
		"the later one is done":                    {"", "", core.ErasureStatusDeleted, true},
	} {
		t.Run(name, func(t *testing.T) {
			w := newErWorld(t)
			later := keptThenAsked(t, w, tc.stopAt)

			if s := later.GetString("state"); tc.state != "" && s != tc.state {
				t.Fatalf("the later request is %s", s)
			}

			if erased := core.IsErasedAccount(w.fresh(t, w.users["mix"])); erased != tc.erased {
				t.Fatalf("erased %v", erased)
			}

			// the premise: the earlier request does not name the person any more
			earlier := 0

			for _, r := range w.erasures(t) {
				if r.Id != later.Id && strings.HasPrefix(r.GetString("recordRef"), "erased-") {
					earlier++
				}
			}

			if earlier != 1 {
				t.Fatalf("%d earlier requests carry the pseudonym", earlier)
			}

			if s := hostedStatus(t, w); s != tc.want {
				t.Fatalf("status %q, want %q", s, tc.want)
			}
		})
	}
}

// A collection that is gone, or was imported anew, proves nothing about the people.
func TestHostedErasureStatusWithoutItsCollection(t *testing.T) {
	w := newErWorld(t)
	hostedKEK(t, w, true)
	hostedPolicy(t, w, core.ErasurePolicy{WaitDays: 7})

	in := hostedInput(w, w.fresh(t, w.users["mix"]))
	in.Assurance = core.ErasureAssuranceKnown
	req := w.hosted(t, in)

	for _, ref := range []string{"", "pbc_not_there"} {
		req.Set("collectionRef", ref)

		if err := w.app().UnsafeWithoutHooks().SaveNoValidate(req); err != nil {
			t.Fatal(err)
		}

		if s := hostedStatus(t, w); s != core.ErasureStatusScheduled {
			t.Fatalf("collection %q: status %q", ref, s)
		}
	}
}

func TestHostedErasureStatusAfterANewImportOfTheCollection(t *testing.T) {
	w := newErWorld(t)
	hostedKEK(t, w, true)
	hostedPolicy(t, w, core.ErasurePolicy{WaitDays: 7})

	in := hostedInput(w, w.fresh(t, w.users["mix"]))
	in.Assurance = core.ErasureAssuranceKnown
	w.hosted(t, in)

	// the same id and no people, as a deleted and imported collection has
	later := types.NowDateTime().Add(time.Hour).String()

	for _, q := range []*dbx.Query{
		w.app().NonconcurrentDB().Delete("users", dbx.HashExp{"id": in.Subject.Id}),
		w.app().NonconcurrentDB().Update("_collections", dbx.Params{"created": later}, dbx.HashExp{"name": "users"}),
	} {
		if _, err := q.Execute(); err != nil {
			t.Fatal(err)
		}
	}

	if err := w.app().ReloadCachedCollections(); err != nil {
		t.Fatal(err)
	}

	if s := hostedStatus(t, w); s != core.ErasureStatusScheduled {
		t.Fatalf("status %q", s)
	}
}

// brokenKMS is a key service that can stop working.
type brokenKMS struct {
	keys.KeySource
	down  bool
	wraps int
}

func (k *brokenKMS) Wrap(ctx context.Context, dek []byte) ([]byte, error) {
	k.wraps++

	if k.down {
		return nil, errors.New("the key service does not answer")
	}

	return k.KeySource.Wrap(ctx, dek)
}

func useBrokenKMS(t *testing.T, w *erWorld) *brokenKMS {
	t.Helper()
	hostedKEK(t, w, true)

	src, err := core.FieldKeySourceLoader(w.app())
	if err != nil {
		t.Fatal(err)
	}

	k := &brokenKMS{KeySource: src}
	old := core.FieldKeySourceLoader
	core.FieldKeySourceLoader = func(app core.App) (keys.KeySource, error) {
		if app.IsTransactional() {
			t.Error("the key service is asked inside a transaction")
		}

		return k, nil
	}

	t.Cleanup(func() { core.FieldKeySourceLoader = old })

	return k
}

func TestHostedErasureSurvivesTheKeyService(t *testing.T) {
	for name, downFrom := range map[string]string{"from the start": "start", "when the job runs": "job"} {
		t.Run(name, func(t *testing.T) {
			w := newErWorld(t)
			apple := newFakeAppleRevoke(t, w)
			apple.status.Store(http.StatusServiceUnavailable)
			kms := useBrokenKMS(t, w)
			hostedPolicy(t, w, core.ErasurePolicy{GraceDays: zero(), SkipEmail: true})

			u := w.fresh(t, w.users["mix"])
			w.linkApple(t, u)

			core.SetErasureStepHook(func(_ *core.Record, step string) error {
				kms.down = true

				return nil
			})
			t.Cleanup(func() { core.SetErasureStepHook(nil) })

			kms.down = downFrom == "start"
			req := w.hosted(t, hostedInput(w, u))
			done := w.finish(t, req.Id)

			if s := hostedStatus(t, w); s != core.ErasureStatusDeleted {
				t.Fatalf("status %q, error %q", s, done.GetString("error"))
			}

			apple.status.Store(http.StatusOK)

			if _, err := core.RetryErasureRevocations(w.app(), time.Now().Add(time.Hour)); err != nil {
				t.Fatal(err)
			}

			if s := appleOutcome(t, w, req.Id); s != core.ErasureProviderRevoked {
				t.Fatalf("outcome %q", s)
			}
		})
	}
}

func TestErasurePolicyLeavesOtherRequestsAlone(t *testing.T) {
	w := newErWorld(t)
	hostedPolicy(t, w, core.ErasurePolicy{GraceDays: zero(), SkipEmail: true})

	req := w.request(t, w.fresh(t, w.users["mix"]), nil) // by a superuser, who named no days

	left := time.Until(req.GetDateTime("graceUntil").Time())
	if req.GetString("state") != core.DataRequestStateGrace || left < 13*24*time.Hour {
		t.Fatalf("state %s, %s left", req.GetString("state"), left)
	}
}

func TestHostedErasureTokensEndWithTheRequest(t *testing.T) {
	for name, kek := range map[string]bool{"sealed": true, "in memory": false} {
		t.Run(name, func(t *testing.T) {
			w := newErWorld(t)
			apple := newFakeAppleRevoke(t, w)
			hostedKEK(t, w, kek)

			u := w.fresh(t, w.users["mix"])
			w.linkApple(t, u)

			// the link in the email is never opened
			req := w.hosted(t, hostedInput(w, u))
			if req.GetString("providerTokens") == "" || !core.ErasureTokensReadable(w.app(), req) {
				t.Fatal("there is no token to drop")
			}

			req.Set("tokenExpires", types.NowDateTime().Add(-time.Minute))

			if err := w.app().SaveNoValidate(req); err != nil {
				t.Fatal(err)
			}

			before := req.Clone()

			if n, err := core.ExpireErasureConfirmations(w.app()); n != 1 || err != nil {
				t.Fatalf("%d expired, %v", n, err)
			}

			gone := func(id string) {
				t.Helper()

				r, _ := w.app().FindRecordById(core.CollectionNameDataRequests, id)
				if r.GetString("providerTokens") != "" {
					t.Fatalf("a request that is %s keeps the token", r.GetString("state"))
				}
			}

			gone(req.Id)

			if !kek && core.ErasureTokensReadable(w.app(), before) {
				t.Fatal("the memory keeps the token")
			}

			if s := hostedStatus(t, w); s != core.ErasureStatusExpired {
				t.Fatalf("status %q", s)
			}

			// the email cannot be sent
			core.ErasureNotifier = func(core.App, *core.ErasureNotice) error { return errors.New("no mail server") }

			_, err := core.RequestHostedErasure(w.app(), hostedInput(w, u))
			wantErasureCode(t, err, core.ErasureCodeMail)

			for _, r := range w.erasures(t) {
				gone(r.Id)
			}

			if apple.calls.Load() != 0 {
				t.Fatal("a token was revoked for an account that stays")
			}
		})
	}
}
