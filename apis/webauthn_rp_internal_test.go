package apis

import (
	"context"
	"log/slog"
	"reflect"
	"sync"
	"testing"

	"github.com/doodlemania2/claviger/core"
)

func rpTestCollection(name, rpID string) *core.Collection {
	c := core.NewAuthCollection(name)
	c.WebAuthn.Enabled = true
	c.WebAuthn.RPID = rpID

	return c
}

func TestInitWebAuthnForCollectionRPID(t *testing.T) {
	app := newWebAuthnInitTestApp(t)
	t.Setenv("WEBAUTHN_RP_ID", "")
	t.Setenv("WEBAUTHN_RP_ORIGINS", "")

	wa, err := initWebAuthnFor(app, rpTestCollection("fedhome", "fedhome.app"))
	if err != nil {
		t.Fatal(err)
	}

	if wa.Config.RPID != "fedhome.app" {
		t.Fatalf("RPID = %q, want fedhome.app", wa.Config.RPID)
	}
	// ceremonies keep running on the Claviger host: its origin is the one accepted
	if !reflect.DeepEqual(wa.Config.RPOrigins, []string{"https://auth.example.com"}) {
		t.Fatalf("RPOrigins = %v", wa.Config.RPOrigins)
	}

	// the options a browser receives carry the property's RP ID
	opts, _, err := wa.BeginRegistration(newWebAuthnDecoyUser(rpTestCollection("fedhome", ""), "x"))
	if err != nil {
		t.Fatal(err)
	}
	if opts.Response.RelyingParty.ID != "fedhome.app" {
		t.Fatalf("rp.id = %q", opts.Response.RelyingParty.ID)
	}
	assertion, _, err := beginWebAuthnLogin(wa, newWebAuthnDecoyUser(rpTestCollection("fedhome", ""), "x"))
	if err != nil {
		t.Fatal(err)
	}
	if assertion.Response.RelyingPartyID != "fedhome.app" {
		t.Fatalf("rpId = %q", assertion.Response.RelyingPartyID)
	}
}

func TestInitWebAuthnForEmptyCollectionRPIDIsTheInstanceDefault(t *testing.T) {
	app := newWebAuthnInitTestApp(t)
	t.Setenv("WEBAUTHN_RP_ID", "")
	t.Setenv("WEBAUTHN_RP_ORIGINS", "")

	base, err := initWebAuthnFor(app, nil)
	if err != nil {
		t.Fatal(err)
	}
	same, err := initWebAuthnFor(app, rpTestCollection("plain", ""))
	if err != nil {
		t.Fatal(err)
	}
	if base != same {
		t.Fatal("a collection without rpId must share the instance default relying party")
	}
	if base.Config.RPID != "auth.example.com" {
		t.Fatalf("RPID = %q", base.Config.RPID)
	}

	t.Setenv("WEBAUTHN_RP_ID", "example.com")
	rp, err := EffectiveRPID(app, rpTestCollection("plain", ""))
	if err != nil || rp != "example.com" {
		t.Fatalf("EffectiveRPID = %q, %v; want the env default example.com", rp, err)
	}
	rp, err = EffectiveRPID(app, rpTestCollection("fedhome", "fedhome.app"))
	if err != nil || rp != "fedhome.app" {
		t.Fatalf("EffectiveRPID = %q, %v; want fedhome.app", rp, err)
	}
}

func TestInitWebAuthnForManyRPIDsInOneProcess(t *testing.T) {
	app := newWebAuthnInitTestApp(t)
	t.Setenv("WEBAUTHN_RP_ID", "")
	t.Setenv("WEBAUTHN_RP_ORIGINS", "")

	a := rpTestCollection("a", "fedhome.app")
	b := rpTestCollection("b", "chores.app")

	waA, err := initWebAuthnFor(app, a)
	if err != nil {
		t.Fatal(err)
	}
	waB, err := initWebAuthnFor(app, b)
	if err != nil {
		t.Fatal(err)
	}
	waDefault, err := initWebAuthnFor(app, nil)
	if err != nil {
		t.Fatal(err)
	}

	if waA.Config.RPID != "fedhome.app" || waB.Config.RPID != "chores.app" || waDefault.Config.RPID != "auth.example.com" {
		t.Fatalf("mixed relying parties: %q %q %q", waA.Config.RPID, waB.Config.RPID, waDefault.Config.RPID)
	}

	// alternating callers must hit the cache, not rebuild (no thrash)
	for i := 0; i < 5; i++ {
		gotA, _ := initWebAuthnFor(app, a)
		gotB, _ := initWebAuthnFor(app, b)
		gotD, _ := initWebAuthnFor(app, nil)
		if gotA != waA || gotB != waB || gotD != waDefault {
			t.Fatal("the relying-party cache thrashed between collections")
		}
	}

	if keys := webauthnRPCacheKeys(app); len(keys) != 3 {
		t.Fatalf("expected 3 cache entries, got %v", keys)
	}
}

func TestInitWebAuthnForRPIDGuards(t *testing.T) {
	app := newWebAuthnInitTestApp(t)
	t.Setenv("WEBAUTHN_RP_ID", "")
	t.Setenv("WEBAUTHN_RP_ORIGINS", "")

	// a stored value that bypassed validation (an IP) still fails closed
	if _, err := initWebAuthnFor(app, rpTestCollection("bad", "10.0.0.1")); err == nil {
		t.Fatal("an IP RP ID must be refused")
	}
}

type captureHandler struct {
	mu     sync.Mutex
	levels map[string]slog.Level
}

func (h *captureHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *captureHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	h.levels[r.Message] = r.Level
	h.mu.Unlock()

	return nil
}
func (h *captureHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *captureHandler) WithGroup(string) slog.Handler      { return h }

func TestWebAuthnRPMismatchWarnsOnlyForInstanceDefault(t *testing.T) {
	h := &captureHandler{levels: map[string]slog.Level{}}
	prev := slog.Default()
	slog.SetDefault(slog.New(h))
	t.Cleanup(func() { slog.SetDefault(prev) })

	app := newWebAuthnInitTestApp(t)
	t.Setenv("WEBAUTHN_RP_ORIGINS", "")

	// collection setting: a related-origin RP ID is the point, not a mistake
	t.Setenv("WEBAUTHN_RP_ID", "")
	if _, err := initWebAuthnFor(app, rpTestCollection("fedhome", "fedhome.app")); err != nil {
		t.Fatal(err)
	}
	if _, warned := h.levels["webauthn_rp_config_mismatch"]; warned {
		t.Fatal("a collection RP ID must not raise the mismatch warning")
	}
	if lvl, ok := h.levels["webauthn_rp_related_origin"]; !ok || lvl != slog.LevelDebug {
		t.Fatalf("collection RP ID: logged=%v level=%v, want a debug line", ok, lvl)
	}

	// instance default (env) keeps the warning
	delete(h.levels, "webauthn_rp_config_mismatch")
	t.Setenv("WEBAUTHN_RP_ID", "other.test")
	if _, err := initWebAuthnFor(app, nil); err != nil {
		t.Fatal(err)
	}
	if lvl, ok := h.levels["webauthn_rp_config_mismatch"]; !ok || lvl != slog.LevelWarn {
		t.Fatalf("instance default mismatch: logged=%v level=%v, want warn", ok, lvl)
	}
}

// webauthnRPCacheKeys lists the relying-party cache keys held by the app.
func webauthnRPCacheKeys(app core.App) []string {
	cache := webauthnRPCacheOf(app)
	cache.mu.Lock()
	defer cache.mu.Unlock()

	keys := make([]string, 0, len(cache.entries))
	for k := range cache.entries {
		keys = append(keys, k)
	}

	return keys
}
