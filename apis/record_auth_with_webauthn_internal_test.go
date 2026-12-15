package apis

import (
	"reflect"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
)

func newWebAuthnInitTestApp(t *testing.T) *core.BaseApp {
	t.Helper()

	app := core.NewBaseApp(core.BaseAppConfig{})

	app.Settings().Meta.AppName = "PocketBase Test"
	app.Settings().Meta.AppURL = "https://auth.example.com"

	return app
}

func TestInitWebAuthnFallbackToAppURL(t *testing.T) {
	app := newWebAuthnInitTestApp(t)

	t.Setenv("WEBAUTHN_RP_ID", "")
	t.Setenv("WEBAUTHN_RP_ORIGINS", "")

	wa, err := initWebAuthnFor(app, nil)
	if err != nil {
		t.Fatal(err)
	}

	if wa.Config.RPID != "auth.example.com" {
		t.Fatalf("expected fallback RPID %q, got %q", "auth.example.com", wa.Config.RPID)
	}

	if !reflect.DeepEqual(wa.Config.RPOrigins, []string{"https://auth.example.com"}) {
		t.Fatalf("expected fallback RPOrigins %v, got %v", []string{"https://auth.example.com"}, wa.Config.RPOrigins)
	}
}

func TestInitWebAuthnUsesEnvOverrides(t *testing.T) {
	app := newWebAuthnInitTestApp(t)

	t.Setenv("WEBAUTHN_RP_ID", "example.com")
	t.Setenv("WEBAUTHN_RP_ORIGINS", "https://app.example.com")

	wa, err := initWebAuthnFor(app, nil)
	if err != nil {
		t.Fatal(err)
	}

	if wa.Config.RPID != "example.com" {
		t.Fatalf("expected override RPID %q, got %q", "example.com", wa.Config.RPID)
	}

	if !reflect.DeepEqual(wa.Config.RPOrigins, []string{"https://app.example.com"}) {
		t.Fatalf("expected override RPOrigins %v, got %v", []string{"https://app.example.com"}, wa.Config.RPOrigins)
	}
}

func TestInitWebAuthnParsesCommaSeparatedOrigins(t *testing.T) {
	app := newWebAuthnInitTestApp(t)

	t.Setenv("WEBAUTHN_RP_ID", "example.com")
	t.Setenv("WEBAUTHN_RP_ORIGINS", " https://app.example.com, , https://auth.example.com/ , ")

	wa, err := initWebAuthnFor(app, nil)
	if err != nil {
		t.Fatal(err)
	}

	expected := []string{"https://app.example.com", "https://auth.example.com"}
	if !reflect.DeepEqual(wa.Config.RPOrigins, expected) {
		t.Fatalf("expected parsed RPOrigins %v, got %v", expected, wa.Config.RPOrigins)
	}
}

func TestInitWebAuthnCacheBustsOnOverrideChanges(t *testing.T) {
	app := newWebAuthnInitTestApp(t)

	t.Setenv("WEBAUTHN_RP_ID", "example.com")
	t.Setenv("WEBAUTHN_RP_ORIGINS", "https://app.example.com")

	wa1, err := initWebAuthnFor(app, nil)
	if err != nil {
		t.Fatal(err)
	}

	if keys := webauthnRPCacheKeys(app); len(keys) != 1 {
		t.Fatalf("expected one cache entry after the first call, got %v", keys)
	}

	t.Setenv("WEBAUTHN_RP_ORIGINS", "https://auth.example.com")

	wa2, err := initWebAuthnFor(app, nil)
	if err != nil {
		t.Fatal(err)
	}

	if wa1 == wa2 {
		t.Fatal("expected a rebuilt webauthn instance when overrides change")
	}

	if keys := webauthnRPCacheKeys(app); len(keys) != 2 {
		t.Fatalf("expected a second cache entry under a new key, got %v", keys)
	}

	if !reflect.DeepEqual(wa2.Config.RPOrigins, []string{"https://auth.example.com"}) {
		t.Fatalf("expected updated RPOrigins %v, got %v", []string{"https://auth.example.com"}, wa2.Config.RPOrigins)
	}
}

// TestInitWebAuthnRejectsIPRelyingPartyID pins the RP-ID domain requirement.
//
// go-webauthn v0.18.0 started rejecting IP-based RP-IDs, which v0.17.4 had
// accepted. An IP RP-ID could never complete a real ceremony anyway (browsers
// refuse it), so the fork fails fast with an actionable message rather than
// surfacing the library error. This test keeps that behaviour stable across
// future library bumps.
func TestInitWebAuthnRejectsIPRelyingPartyID(t *testing.T) {
	scenarios := []struct {
		name   string
		appURL string
	}{
		{"ipv4 loopback", "http://127.0.0.1:8090"},
		{"ipv6 loopback", "http://[::1]:8090"},
	}

	for _, s := range scenarios {
		t.Run(s.name, func(t *testing.T) {
			app := newWebAuthnInitTestApp(t)
			app.Settings().Meta.AppURL = s.appURL

			t.Setenv("WEBAUTHN_RP_ID", "")
			t.Setenv("WEBAUTHN_RP_ORIGINS", "")

			wa, err := initWebAuthnFor(app, nil)
			if err == nil {
				t.Fatalf("expected an error for RP-ID %q, got %v", s.appURL, wa)
			}
			if !strings.Contains(err.Error(), "must be a domain") {
				t.Fatalf("expected a domain-requirement error, got %v", err)
			}
		})
	}
}

// TestInitWebAuthnLocalhostStillSupported guards the supported local-dev path:
// plain http on localhost must keep working after the IP restriction above.
func TestInitWebAuthnLocalhostStillSupported(t *testing.T) {
	app := newWebAuthnInitTestApp(t)
	app.Settings().Meta.AppURL = "http://localhost:8090"

	t.Setenv("WEBAUTHN_RP_ID", "")
	t.Setenv("WEBAUTHN_RP_ORIGINS", "")

	wa, err := initWebAuthnFor(app, nil)
	if err != nil {
		t.Fatalf("localhost must remain a valid local-dev RP-ID: %v", err)
	}
	if got := wa.Config.RPID; got != "localhost" {
		t.Fatalf("RPID = %q, want %q", got, "localhost")
	}
}

// TestInitWebAuthnIPAppURLWithDomainOverride documents the escape hatch: an
// IP-bound app URL is still usable for local dev by naming a domain RP-ID.
func TestInitWebAuthnIPAppURLWithDomainOverride(t *testing.T) {
	app := newWebAuthnInitTestApp(t)
	app.Settings().Meta.AppURL = "http://127.0.0.1:8090"

	t.Setenv("WEBAUTHN_RP_ID", "localhost")
	t.Setenv("WEBAUTHN_RP_ORIGINS", "http://localhost:8090")

	wa, err := initWebAuthnFor(app, nil)
	if err != nil {
		t.Fatalf("WEBAUTHN_RP_ID override must rescue an IP app URL: %v", err)
	}
	if got := wa.Config.RPID; got != "localhost" {
		t.Fatalf("RPID = %q, want %q", got, "localhost")
	}
}
