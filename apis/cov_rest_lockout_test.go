package apis_test

import (
	"errors"
	"net/http"
	"testing"

	"github.com/doodlemania2/claviger/core"
)

// A password attempt that ends without a verdict on the password (here a hook
// refuses before the password is looked at) gives its reserved slot back, so
// such failures cannot lock the owner out.
func TestAccountLockoutReleasesSlotWithoutVerdict(t *testing.T) {
	app := covApp(t)
	app.Settings().AccountLockout = core.AccountLockoutConfig{MaxFailures: 2, WindowSeconds: 60}

	if err := app.Save(app.Settings()); err != nil {
		t.Fatal(err)
	}

	mux := covMux(t, app)
	url := "/api/collections/clients/auth-with-password"
	creds := `{"identity":"test@example.com","password":"1234567890"}`

	refuse := true
	app.OnRecordAuthWithPasswordRequest().BindFunc(func(e *core.RecordAuthWithPasswordRequestEvent) error {
		if refuse {
			return e.InternalServerError("", errors.New("custom refusal"))
		}

		return e.Next()
	})

	// five refusals: more than MaxFailures, none of them a wrong password
	for i := 0; i < 5; i++ {
		if rec := covDo(mux, http.MethodPost, url, creds, ""); rec.Code != http.StatusInternalServerError {
			t.Fatalf("attempt %d: %d %s", i, rec.Code, rec.Body.String())
		}
	}

	refuse = false

	if rec := covDo(mux, http.MethodPost, url, creds, ""); rec.Code != http.StatusOK {
		t.Fatalf("the slots of the verdict-less attempts must have been given back, got %d %s", rec.Code, rec.Body.String())
	}
}
