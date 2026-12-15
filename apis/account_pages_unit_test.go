package apis

import (
	"regexp"
	"strings"
	"testing"
)

// the page script must not link against the passkeys client at load: during a
// rolling deploy it can reach an older replica whose client lacks an export, and
// a module that fails to link leaves the form to submit natively.
func TestAccountPageScriptLoadsThePasskeysClientLazily(t *testing.T) {
	t.Parallel()

	for _, js := range []string{accountPagesJS, accountPagesJSVersioned} {
		if regexp.MustCompile(`(?m)^\s*import\s[^(]`).MatchString(js) {
			t.Fatal("top-level static import in the account pages script")
		}

		if strings.Contains(js, "from \"/api/passkeys-client") {
			t.Fatal("static import of the passkeys client")
		}
	}

	if !strings.Contains(accountPagesJSVersioned, `import("`+PasskeysClientURL()+`")`) {
		t.Fatal("the lazy import does not name the versioned client URL")
	}

	// the import sits inside passkeyReset, so the other kinds never load the client
	i := strings.Index(accountPagesJS, `import("/api/passkeys-client.js")`)
	j := strings.Index(accountPagesJS, "async function passkeyReset()")
	k := strings.Index(accountPagesJS, `form.addEventListener("submit"`)

	if j < 0 || k < 0 || i < j || i > k {
		t.Fatalf("the dynamic import is outside passkeyReset: %d %d %d", i, j, k)
	}
}

// a failed script must never leak the fields into the URL: every form posts.
func TestAccountPageFormsPostWithoutAnAction(t *testing.T) {
	t.Parallel()

	forms := regexp.MustCompile(`<form\b[^>]*>`).FindAllString(accountPageTemplate.Tree.Root.String(), -1)
	if len(forms) < 4 {
		t.Fatalf("expected the four account forms, got %d", len(forms))
	}

	for _, f := range forms {
		if !strings.Contains(f, `method="post"`) || strings.Contains(f, "action=") {
			t.Fatalf("form must post with no action: %s", f)
		}
	}
}
