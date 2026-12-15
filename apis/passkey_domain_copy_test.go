package apis_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Every script that tells the person their browser refuses the passkey domain
// adds the site-owner hint right after it, and the scripts that fail a step-up
// never use the "create your passkey" wording.
func TestPasskeyDomainCopyInScripts(t *testing.T) {
	t.Parallel()

	var files []string

	for _, glob := range []string{"orgs_pages/*.js", "hosted_assets/*.js"} {
		m, err := filepath.Glob(glob)
		if err != nil {
			t.Fatal(err)
		}

		files = append(files, m...)
	}

	// scripts inlined in Go sources: the account pages and the OIDC sign-in page
	inline := map[string]bool{"account_pages.go": true, "../oidc/assets.go": true}
	for f := range inline {
		files = append(files, f)
	}

	if len(files) == 0 {
		t.Fatal("no scripts found")
	}

	seen := 0

	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}

		src := string(b)
		if !strings.Contains(src, `"js.passkeys.unsupportedDomain"`) {
			continue
		}

		seen++

		if !strings.Contains(src, `"js.passkeys.unsupportedDomainHint"`) {
			t.Errorf("%s shows the refused-domain message without the site-owner hint", f)
		}

		// the account pages template legitimately shows that text in its markup
		if !inline[f] && strings.Contains(src, `"js.passkeys.otherBrowser"`) {
			t.Errorf("%s uses the create-your-passkey text in a script", f)
		}
	}

	if seen < 7 {
		t.Errorf("only %d scripts show the refused-domain message", seen)
	}
}
