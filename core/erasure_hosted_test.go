package core_test

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/doodlemania2/claviger/core"
)

// Fork-local: erasures proved on the hosted page, and the revocation of the
// Sign in with Apple token (docs/specs/erasure-provider-proof.md).

const (
	hostedAppleToken  = "apple-refresh-token-very-secret"
	hostedStatusToken = "status-token-0123456789-0123456789"
)

// fakeAppleRevoke answers /auth/revoke with the status it holds.
type fakeAppleRevoke struct {
	status atomic.Int32
	calls  atomic.Int32
	last   atomic.Value
}

func newFakeAppleRevoke(t *testing.T, w *erWorld) *fakeAppleRevoke {
	t.Helper()

	f := &fakeAppleRevoke{}
	f.status.Store(http.StatusOK)

	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.calls.Add(1)
		f.last.Store(r.URL.Path + " " + r.PostForm.Get("token"))
		rw.WriteHeader(int(f.status.Load()))
	}))
	t.Cleanup(srv.Close)

	col, err := w.app().FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}

	col.OAuth2.Enabled = true
	col.OAuth2.Providers = []core.OAuth2ProviderConfig{{Name: "apple", ClientId: "app.example", ClientSecret: "s", TokenURL: srv.URL + "/auth/token"}}
	mustSave(t, w.app(), col)

	return f
}

func hostedKEK(t *testing.T, w *erWorld, on bool) {
	t.Helper()

	kek := ""
	if on {
		kek = base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	}

	t.Setenv("CLAVIGER_KEK", kek)
	t.Setenv("CLAVIGER_KEK_FILE", "")
	w.app().Store().Remove("__clavigerFieldKeySource__")
}

func hostedPolicy(t *testing.T, w *erWorld, p core.ErasurePolicy) {
	t.Helper()

	w.app().Settings().Erasure.Collections = map[string]core.ErasurePolicy{"users": p}
	mustSave(t, w.app(), w.app().Settings())
}

func (w *erWorld) linkApple(t *testing.T, u *core.Record) {
	t.Helper()

	w.seed(t, core.CollectionNameExternalAuths, map[string]any{
		"collectionRef": u.Collection().Id, "recordRef": u.Id, "provider": "apple", "providerId": "apple-" + u.Id,
	})
}

func hostedInput(w *erWorld, u *core.Record) core.HostedErasureInput {
	return core.HostedErasureInput{
		Subject: u, Proof: core.ErasureProofProvider, Provider: "apple", Assurance: core.ErasureAssuranceStrong, Client: "client-1",
		StatusToken: hostedStatusToken, Ctx: w.ctx,
		Tokens: []core.ErasureProviderToken{{Provider: "apple", Token: hostedAppleToken, Hint: "refresh_token"}},
	}
}

func (w *erWorld) hosted(t *testing.T, in core.HostedErasureInput) *core.Record {
	t.Helper()

	req, err := core.RequestHostedErasure(w.app(), in)
	if err != nil {
		t.Fatalf("hosted erasure: %v", err)
	}

	return req
}

func hostedStatus(t *testing.T, w *erWorld) string {
	t.Helper()

	st, err := core.HostedErasureStatus(w.app(), hostedStatusToken)
	if err != nil {
		t.Fatal(err)
	}

	if st == nil {
		return ""
	}

	return strings.TrimSuffix(st.Status+":"+st.Code, ":")
}

func wantErasureCode(t *testing.T, err error, code string) {
	t.Helper()

	var ee *core.ErasureError
	if !errors.As(err, &ee) || ee.Code != code {
		t.Fatalf("got %v, want the code %s", err, code)
	}
}

func appleOutcome(t *testing.T, w *erWorld, id string) string {
	t.Helper()

	r, err := w.app().FindRecordById(core.CollectionNameDataRequests, id)
	if err != nil {
		t.Fatal(err)
	}

	res := erResult(t, r)
	if len(res.Providers) != 1 || res.Providers[0].Provider != "apple" {
		t.Fatalf("providers: %+v", res.Providers)
	}

	return res.Providers[0].Status
}

func TestHostedErasureKeepsTheEmailedLinkByDefault(t *testing.T) {
	w := newErWorld(t)
	newFakeAppleRevoke(t, w)
	hostedKEK(t, w, true)

	u := w.fresh(t, w.users["mix"])
	w.linkApple(t, u)

	req := w.hosted(t, hostedInput(w, u))

	if req.GetString("state") != core.DataRequestStateAwaitingConfirmation || w.noticeCount("confirm") != 1 {
		t.Fatalf("a strong proof must not skip the email unless the collection allows it: %s", req.GetString("state"))
	}

	if s := hostedStatus(t, w); s != core.ErasureStatusConfirmEmail {
		t.Fatalf("status %q", s)
	}

	// the token is on the row, sealed
	raw := req.GetString("providerTokens")
	if raw == "" || strings.Contains(raw, hostedAppleToken) || !strings.Contains(raw, "wrapped") {
		t.Fatalf("the stored token: %q", raw)
	}

	// the emailed link starts the grace period of the instance, and a cancel drops the token
	if _, err := core.ConfirmErasure(w.app(), w.ctx, w.lastNotice("confirm").Token, ""); err != nil {
		t.Fatal(err)
	}

	if s := hostedStatus(t, w); s != core.ErasureStatusScheduled {
		t.Fatalf("status %q", s)
	}

	if _, err := core.CancelErasureByToken(w.app(), w.ctx, w.lastNotice("grace").Token, ""); err != nil {
		t.Fatal(err)
	}

	if s := hostedStatus(t, w); s != core.ErasureStatusCancelled {
		t.Fatalf("status %q", s)
	}

	r, _ := w.app().FindRecordById(core.CollectionNameDataRequests, req.Id)
	if r.GetString("providerTokens") != "" {
		t.Fatal("a cancelled request keeps the token")
	}
}

func TestHostedErasureSkipsTheEmailOnlyForAStrongProofAndASettingOfTheCollection(t *testing.T) {
	w := newErWorld(t)
	newFakeAppleRevoke(t, w)
	hostedKEK(t, w, true)
	hostedPolicy(t, w, core.ErasurePolicy{GraceDays: zero(), SkipEmail: true})

	weak := hostedInput(w, w.fresh(t, w.users["mix"]))
	weak.Assurance = core.ErasureAssuranceKnown

	req := w.hosted(t, weak)
	if req.GetString("state") != core.DataRequestStateAwaitingConfirmation {
		t.Fatalf("a weak proof skipped the email: %s", req.GetString("state"))
	}

	// a strong one replaces the request that waits for its link
	u := w.fresh(t, w.users["mix"])
	w.linkApple(t, u)

	strong := w.hosted(t, hostedInput(w, u))
	w.finish(t, strong.Id)

	old, _ := w.app().FindRecordById(core.CollectionNameDataRequests, req.Id)
	if old.GetString("state") != core.DataRequestStateCancelled {
		t.Fatalf("the replaced request is %s", old.GetString("state"))
	}

	if got := w.fresh(t, w.users["mix"]); !core.IsErasedAccount(got) {
		t.Fatal("the account was not erased")
	}

	st, _ := core.HostedErasureStatus(w.app(), hostedStatusToken)
	if st == nil || st.At.IsZero() && st.Status == core.ErasureStatusDeleted {
		t.Fatalf("status %+v", st)
	}
}

func TestHostedErasureSettingDoesNotTouchTheOrdinaryRequest(t *testing.T) {
	w := newErWorld(t)
	hostedPolicy(t, w, core.ErasurePolicy{GraceDays: zero(), SkipEmail: true})

	u := w.fresh(t, w.users["mix"])

	req, err := core.RequestErasure(w.app(), core.ErasureRequestInput{Subject: u, Requester: u, Mode: core.ErasureModeSelf, Ctx: w.ctx})
	if err != nil {
		t.Fatal(err)
	}

	if req.GetString("state") != core.DataRequestStateAwaitingConfirmation {
		t.Fatalf("state %s", req.GetString("state"))
	}

	want := core.ErasurePlan{Email: true, Days: core.ErasureDefaultGraceDays}
	if got := core.HostedErasurePlan(w.app(), core.NewAuthCollection("others"), core.ErasureAssuranceStrong); got != want {
		t.Fatalf("the setting of one collection leaks into another: %+v", got)
	}
}

func TestHostedErasureRevokesAppleAndForgetsTheToken(t *testing.T) {
	w := newErWorld(t)
	apple := newFakeAppleRevoke(t, w)
	hostedKEK(t, w, true)
	hostedPolicy(t, w, core.ErasurePolicy{GraceDays: zero(), SkipEmail: true})

	u := w.fresh(t, w.users["mix"])
	w.linkApple(t, u)

	req := w.hosted(t, hostedInput(w, u))
	done := w.finish(t, req.Id)

	if apple.calls.Load() != 1 || apple.last.Load() != "/auth/revoke "+hostedAppleToken {
		t.Fatalf("calls %d, last %v", apple.calls.Load(), apple.last.Load())
	}

	if s := appleOutcome(t, w, req.Id); s != core.ErasureProviderRevoked {
		t.Fatalf("outcome %q", s)
	}

	if done.GetString("providerTokens") != "" {
		t.Fatal("the token outlives its use")
	}

	if s := hostedStatus(t, w); s != core.ErasureStatusDeleted {
		t.Fatalf("status %q", s)
	}
}

func TestHostedErasureIsNotHeldUpByAppleAndRetries(t *testing.T) {
	for name, kek := range map[string]bool{"sealed": true, "in memory": false} {
		t.Run(name, func(t *testing.T) {
			w := newErWorld(t)
			apple := newFakeAppleRevoke(t, w)
			apple.status.Store(http.StatusServiceUnavailable)
			hostedKEK(t, w, kek)
			hostedPolicy(t, w, core.ErasurePolicy{GraceDays: zero(), SkipEmail: true})

			u := w.fresh(t, w.users["mix"])
			w.linkApple(t, u)

			req := w.hosted(t, hostedInput(w, u))
			done := w.finish(t, req.Id)

			if !core.IsErasedAccount(w.fresh(t, w.users["mix"])) || hostedStatus(t, w) != core.ErasureStatusDeleted {
				t.Fatal("Apple being down held up the erasure")
			}

			if s := appleOutcome(t, w, req.Id); s != core.ErasureProviderPending {
				t.Fatalf("outcome %q", s)
			}

			if strings.Contains(done.GetString("providerTokens"), hostedAppleToken) {
				t.Fatal("the token is stored in the clear")
			}

			// not before its time
			if n, _ := core.RetryErasureRevocations(w.app(), time.Now()); n != 0 {
				t.Fatalf("%d early retries", n)
			}

			apple.status.Store(http.StatusOK)

			if n, _ := core.RetryErasureRevocations(w.app(), time.Now().Add(time.Hour)); n != 1 {
				t.Fatalf("%d retries", n)
			}

			if s := appleOutcome(t, w, req.Id); s != core.ErasureProviderRevoked || apple.calls.Load() != 2 {
				t.Fatalf("outcome %q after %d calls", s, apple.calls.Load())
			}

			if n, _ := core.RetryErasureRevocations(w.app(), time.Now().Add(1000*time.Hour)); n != 0 {
				t.Fatal("a finished revocation is tried again")
			}
		})
	}
}

func TestHostedErasureGivesUpOnApple(t *testing.T) {
	w := newErWorld(t)
	apple := newFakeAppleRevoke(t, w)
	apple.status.Store(http.StatusBadRequest)
	hostedKEK(t, w, true)
	hostedPolicy(t, w, core.ErasurePolicy{GraceDays: zero(), SkipEmail: true})

	u := w.fresh(t, w.users["mix"])
	w.linkApple(t, u)

	req := w.hosted(t, hostedInput(w, u))
	w.finish(t, req.Id)

	for i := range 15 {
		if _, err := core.RetryErasureRevocations(w.app(), time.Now().Add(time.Duration(i+1)*100*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}

	if s := appleOutcome(t, w, req.Id); s != core.ErasureProviderFailed || apple.calls.Load() != 10 {
		t.Fatalf("outcome %q after %d calls", s, apple.calls.Load())
	}

	r, _ := w.app().FindRecordById(core.CollectionNameDataRequests, req.Id)
	if r.GetString("providerTokens") != "" {
		t.Fatal("the token is kept after giving up")
	}
}

func TestErasureWithoutATokenSaysAppleIsNotAvailable(t *testing.T) {
	w := newErWorld(t)
	apple := newFakeAppleRevoke(t, w)

	u := w.fresh(t, w.users["mix"])
	w.linkApple(t, u)

	req, _ := w.erase(t, u) // started by a superuser

	if s := appleOutcome(t, w, req.Id); s != core.ErasureProviderNotAvailable || apple.calls.Load() != 0 {
		t.Fatalf("outcome %q after %d calls", s, apple.calls.Load())
	}

	if n := w.lastNotice("result"); n == nil || len(n.Result.Providers) != 1 {
		t.Fatal("the result email does not know about Apple")
	}
}

func TestHostedErasureOfAHeldAccountKeepsItAndItsSignIn(t *testing.T) {
	w := newErWorld(t)
	apple := newFakeAppleRevoke(t, w)
	hostedKEK(t, w, true)
	hostedPolicy(t, w, core.ErasurePolicy{GraceDays: zero(), SkipEmail: true})

	u := w.fresh(t, w.users["mix"])
	w.linkApple(t, u)

	if _, err := core.PlaceLegalHold(w.app(), w.ctx, w.su, core.LegalHoldInput{
		Scope: core.LegalHoldScopeSubject, Subject: u.Id, SubjectCollection: "users", Reason: "litigation",
	}); err != nil {
		t.Fatal(err)
	}

	req := w.hosted(t, hostedInput(w, u)) // not refused, and nothing says "hold"
	w.finish(t, req.Id)

	if s := hostedStatus(t, w); s != "failed:account_kept" {
		t.Fatalf("status %q", s)
	}

	if s := appleOutcome(t, w, req.Id); s != core.ErasureProviderKept || apple.calls.Load() != 0 {
		t.Fatalf("outcome %q after %d calls", s, apple.calls.Load())
	}
}

func TestHostedErasureRefusals(t *testing.T) {
	w := newErWorld(t)
	newFakeAppleRevoke(t, w)
	hostedKEK(t, w, true)

	// qed is the only guardian of kid2
	_, err := core.RequestHostedErasure(w.app(), hostedInput(w, w.fresh(t, w.users["qed"])))
	wantErasureCode(t, err, core.ErasureCodeLastGuardian)
	wantErasureCode(t, core.CheckErasure(w.app(), w.fresh(t, w.users["qed"])), core.ErasureCodeLastGuardian)

	in := hostedInput(w, w.su)
	_, err = core.RequestHostedErasure(w.app(), in)
	wantErasureCode(t, err, core.ErasureCodeForbidden)

	in = hostedInput(w, w.fresh(t, w.users["mix"]))
	in.Proof = ""
	_, err = core.RequestHostedErasure(w.app(), in)
	wantErasureCode(t, err, core.ErasureCodeForbidden)

	// one that is confirmed is not replaced
	w.request(t, w.fresh(t, w.users["mix"]), nil)
	_, err = core.RequestHostedErasure(w.app(), hostedInput(w, w.fresh(t, w.users["mix"])))
	wantErasureCode(t, err, core.ErasureCodeActive)

	if s := hostedStatus(t, w); s != "" {
		t.Fatalf("a refused request has the status %q", s)
	}
}

func TestHostedErasureWithoutAnAddress(t *testing.T) {
	w := newErWorld(t)
	newFakeAppleRevoke(t, w)
	hostedKEK(t, w, true)

	u := w.fresh(t, w.users["mix"])
	u.SetEmail("")

	if err := w.app().SaveNoValidate(u); err != nil {
		t.Fatal(err)
	}

	_, err := core.RequestHostedErasure(w.app(), hostedInput(w, u))
	wantErasureCode(t, err, core.ErasureCodeNoEmail)

	hostedPolicy(t, w, core.ErasurePolicy{SkipEmail: true})

	if req := w.hosted(t, hostedInput(w, u)); req.GetString("state") != core.DataRequestStateGrace {
		t.Fatalf("state %s", req.GetString("state"))
	}
}

func TestErasurePolicyIsValidated(t *testing.T) {
	w := newErWorld(t)
	days := 31

	w.app().Settings().Erasure.Collections = map[string]core.ErasurePolicy{"users": {GraceDays: &days}}
	if err := w.app().Save(w.app().Settings()); err == nil {
		t.Fatal("31 days of grace were accepted")
	}

	for _, n := range []int{-1, 31} {
		w.app().Settings().Erasure.Collections = map[string]core.ErasurePolicy{"users": {WaitDays: n}}
		if err := w.app().Save(w.app().Settings()); err == nil {
			t.Fatalf("a waiting period of %d days was accepted", n)
		}
	}
}

func TestHostedErasurePlan(t *testing.T) {
	w := newErWorld(t)
	users := w.users["mix"].Collection()
	strong, known, recent := core.ErasureAssuranceStrong, core.ErasureAssuranceKnown, core.ErasureAssuranceRecent
	newKey := core.ErasureAssuranceNewPasskey
	link := core.ErasurePlan{Email: true, Days: 14}

	for name, c := range map[string]struct {
		policy core.ErasurePolicy
		want   map[core.ErasureAssurance]core.ErasurePlan
	}{
		"defaults":  {want: map[core.ErasureAssurance]core.ErasurePlan{strong: link, known: link, newKey: link, recent: link, "": link}},
		"skipEmail": {core.ErasurePolicy{SkipEmail: true}, map[core.ErasureAssurance]core.ErasurePlan{strong: {Days: 14}, known: link, recent: link}},
		"at once": {
			core.ErasurePolicy{GraceDays: zero(), SkipEmail: true},
			map[core.ErasureAssurance]core.ErasurePlan{strong: {}, known: {Email: true}, recent: link, "": link},
		},
		"waitDays": {
			core.ErasurePolicy{WaitDays: 7},
			map[core.ErasureAssurance]core.ErasurePlan{strong: {Days: 7}, known: {Days: 7}, recent: link, "": link},
		},
		"both": {
			core.ErasurePolicy{GraceDays: zero(), SkipEmail: true, WaitDays: 7},
			map[core.ErasureAssurance]core.ErasurePlan{strong: {}, known: {Days: 7}, newKey: {Days: 30}, recent: link},
		},
	} {
		w.app().Settings().Erasure.Collections = map[string]core.ErasurePolicy{"users": c.policy}

		for a, want := range c.want {
			if got := core.HostedErasurePlan(w.app(), users, a); got != want {
				t.Errorf("%s, %q: %+v, want %+v", name, a, got, want)
			}
		}
	}
}

// whatever an operator writes, without a strong proof there is a link to open
// or a day to change one's mind
func TestHostedErasureIsNeverImmediateWithoutAStrongProof(t *testing.T) {
	w := newErWorld(t)
	users := w.users["mix"].Collection()
	w.app().Settings().Erasure.GraceDays = zero()

	for _, wait := range []int{-5, 0, 1, 99} {
		for _, skip := range []bool{true, false} {
			w.app().Settings().Erasure.Collections = map[string]core.ErasurePolicy{"users": {GraceDays: zero(), SkipEmail: skip, WaitDays: wait}}

			for _, a := range []core.ErasureAssurance{core.ErasureAssuranceKnown, core.ErasureAssuranceNewPasskey, core.ErasureAssuranceRecent, "", "made up"} {
				if p := core.HostedErasurePlan(w.app(), users, a); !p.Email && p.Days < 1 {
					t.Errorf("waitDays %d, skipEmail %v, %q: %+v", wait, skip, a, p)
				}
			}

			if p := core.HostedErasurePlan(w.app(), users, core.ErasureAssuranceRecent); !p.Email || p.Days < 1 {
				t.Errorf("a recent link: %+v", p)
			}
		}
	}
}

func TestHostedErasureWaitingPeriodNeedsNoAddress(t *testing.T) {
	w := newErWorld(t)
	apple := newFakeAppleRevoke(t, w)
	hostedKEK(t, w, true)
	hostedPolicy(t, w, core.ErasurePolicy{WaitDays: 7})

	u := w.fresh(t, w.users["mix"])
	u.SetEmail("")

	if err := w.app().SaveNoValidate(u); err != nil {
		t.Fatal(err)
	}

	w.linkApple(t, u)

	in := hostedInput(w, u)
	in.Assurance = core.ErasureAssuranceKnown
	req := w.hosted(t, in)

	left := time.Until(req.GetDateTime("graceUntil").Time())
	if req.GetString("state") != core.DataRequestStateGrace || left < 6*24*time.Hour || left > 7*24*time.Hour || !core.IsBanned(w.app(), u) {
		t.Fatalf("state %s, %s left", req.GetString("state"), left)
	}

	// nothing runs before its time
	core.ProcessErasures(w.app())

	if hostedStatus(t, w) != core.ErasureStatusScheduled || apple.calls.Load() != 0 {
		t.Fatalf("status %q", hostedStatus(t, w))
	}

	req.Set("graceUntil", time.Now().Add(-time.Minute))

	if err := w.app().SaveNoValidate(req); err != nil {
		t.Fatal(err)
	}

	w.finish(t, req.Id)

	if hostedStatus(t, w) != core.ErasureStatusDeleted || appleOutcome(t, w, req.Id) != core.ErasureProviderRevoked {
		t.Fatalf("status %q", hostedStatus(t, w))
	}
}
