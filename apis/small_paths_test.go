package apis_test

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/apis"
	"github.com/doodlemania2/claviger/tools/router"
)

// batchCause digs the driver error out of the ApiError layers a request
// handler wraps it in, so the batch can hand a retryable abort to the
// transaction retry loop.
func TestBatchCauseUnwrapsApiErrors(t *testing.T) {
	t.Parallel()

	driver := errors.New("driver: serialization failure")
	plain := errors.New("not an api error")

	if got := apis.BatchCauseForTest(plain); got != plain {
		t.Fatalf("a plain error is returned as is: %v", got)
	}

	if got := apis.BatchCauseForTest(nil); got != nil {
		t.Fatalf("nil stays nil: %v", got)
	}

	one := router.NewApiError(http.StatusBadRequest, "wrapped", driver)
	if got := apis.BatchCauseForTest(one); got != driver {
		t.Fatalf("one layer: %v", got)
	}

	// an ApiError whose data is not an error is the cause itself
	data := router.NewApiError(http.StatusBadRequest, "data", map[string]any{"a": 1})
	if got := apis.BatchCauseForTest(data); got != error(data) {
		t.Fatalf("data that is not an error: %v", got)
	}

	// layers are followed up to a limit, so a cycle of wrappers cannot hang it
	deep := driver
	for range 12 {
		deep = router.NewApiError(http.StatusBadRequest, "layer", deep)
	}

	got := apis.BatchCauseForTest(deep)
	if got == driver {
		t.Fatal("only eight layers are followed")
	}

	if _, ok := got.(*router.ApiError); !ok {
		t.Fatalf("what is left after eight layers is still an ApiError: %T", got)
	}
}

func TestOrgsAssetURLIsVersionedAndRefusesUnknownNames(t *testing.T) {
	t.Parallel()

	names := apis.OrgsAssetNamesForTest()
	if len(names) == 0 {
		t.Fatal("the org pages embed assets")
	}

	for _, n := range names {
		u := apis.OrgsAssetURLForTest(n)
		if !strings.HasPrefix(u, "/orgs/assets/"+n+"?v=") || strings.HasSuffix(u, "?v=") {
			t.Fatalf("%s: %q", n, u)
		}
	}

	defer func() {
		if r := recover(); r == nil || !strings.Contains(fmt.Sprint(r), "unknown asset") {
			t.Fatalf("an unknown asset is a programming error: %v", r)
		}
	}()

	apis.OrgsAssetURLForTest("nope.js")
}
