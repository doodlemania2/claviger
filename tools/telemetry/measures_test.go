package telemetry_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/tools/telemetry"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// counters returns the points of one counter, keyed by "result" or "app/result".
func counters(t *testing.T, r *sdkmetric.ManualReader, name string) map[string]int64 {
	t.Helper()

	var rm metricdata.ResourceMetrics
	if err := r.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}

	out := map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != name {
				continue
			}
			sum, ok := m.Data.(metricdata.Sum[int64])
			if !ok || !sum.IsMonotonic || sum.Temporality != metricdata.CumulativeTemporality {
				t.Fatalf("%s is not a cumulative monotonic counter: %#v", name, m.Data)
			}
			for _, p := range sum.DataPoints {
				var key []string
				for _, a := range p.Attributes.ToSlice() { // sorted by key
					if a.Key != "app" && a.Key != "result" {
						t.Fatalf("%s: unexpected attribute %s", name, a.Key)
					}
					key = append(key, a.Value.AsString())
				}
				out[strings.Join(key, "/")] = p.Value
			}
		}
	}
	return out
}

func setup(t *testing.T, apps string) (*telemetry.Telemetry, *sdkmetric.ManualReader) {
	t.Helper()
	t.Setenv(telemetry.SignInAppsEnv, apps)

	r := sdkmetric.NewManualReader()
	tel, err := telemetry.Setup(context.Background(), telemetry.Options{MetricReaders: []sdkmetric.Reader{r}, Prometheus: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tel.Shutdown(context.Background()) })
	return tel, r
}

func assertCounters(t *testing.T, got, want map[string]int64) {
	t.Helper()
	if fmt.Sprint(got) != fmt.Sprint(want) { // maps print in key order
		t.Fatalf("got %v, want %v", got, want)
	}
}

// Every listed combination is there at 0 before anything happens, in both exports.
func TestMeasuresExistAtZeroFromStart(t *testing.T) {
	tel, r := setup(t, "client:abc=web,client:def=web,collection:members=portal")

	assertCounters(t, counters(t, r, "claviger.signins"), map[string]int64{
		"web/ok": 0, "web/error": 0, "portal/ok": 0, "portal/error": 0, "other/ok": 0, "other/error": 0,
	})
	assertCounters(t, counters(t, r, "claviger.codes.sent"), map[string]int64{"ok": 0, "error": 0})

	rec := httptest.NewRecorder()
	tel.PrometheusHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	n := 0
	for _, line := range strings.Split(rec.Body.String(), "\n") {
		if (strings.HasPrefix(line, "claviger_signins_total{") || strings.HasPrefix(line, "claviger_codes_sent_total{")) && //nolint:misspell // the name of the metric
			strings.HasSuffix(line, " 0") {
			n++
		}
	}
	if n != 8 {
		t.Fatalf("want 8 zero series in the Prometheus text, got %d:\n%s", n, rec.Body.String())
	}
}

func TestMeasuresRecord(t *testing.T) {
	tel, r := setup(t, "client:abc=web,collection:members=portal")

	tel.RecordSignIn(tel.SignInAppOfClient("abc"), true)
	tel.RecordSignIn(tel.SignInAppOfClient("not-listed"), false)
	tel.RecordSignIn(tel.SignInAppOfCollection("pbc_1", "members"), true)
	tel.RecordSignIn(tel.SignInAppOfCollection("members", "renamed"), true)
	tel.RecordSignIn("someone@example.com", true) // not on the list: never an attribute
	tel.RecordCodeSent(true)
	tel.RecordCodeSent(false)

	assertCounters(t, counters(t, r, "claviger.signins"), map[string]int64{
		"web/ok": 1, "web/error": 0, "portal/ok": 2, "portal/error": 0, "other/ok": 1, "other/error": 1,
	})
	assertCounters(t, counters(t, r, "claviger.codes.sent"), map[string]int64{"ok": 1, "error": 1})
}

func TestMeasuresNilSafe(t *testing.T) {
	var tel *telemetry.Telemetry
	tel.RecordSignIn("web", true)
	tel.RecordCodeSent(true)
}

func TestParseSignInApps(t *testing.T) {
	long := strings.Repeat("a", 33)

	apps, problems := telemetry.ParseSignInApps(" client:abc=web , collection:members=portal,,")
	if len(problems) != 0 || fmt.Sprint(apps) != "map[client:abc:web collection:members:portal]" {
		t.Fatalf("valid list: %v %v", apps, problems)
	}

	for _, bad := range []string{
		"abc=web", "client:=web", "client:abc", "client:abc=", "client:abc=Web", "client:abc=a b",
		"client:abc=me@example.com", "client:abc=" + long, "org:abc=web", "client:" + strings.Repeat("x", 256) + "=web",
	} {
		apps, problems := telemetry.ParseSignInApps(bad + ",client:good=web")
		if len(problems) != 1 || len(apps) != 1 {
			t.Errorf("%q: want it refused and the next entry kept, got %v %v", bad, apps, problems)
		}
	}

	if apps, problems := telemetry.ParseSignInApps("client:a=web,client:a=api"); apps["client:a"] != "web" || len(problems) != 1 {
		t.Errorf("a repeated key keeps the first: %v %v", apps, problems)
	}

	var many []string
	for i := range 500 {
		many = append(many, fmt.Sprintf("client:c%d=app-%d", i, i))
	}
	if apps, problems := telemetry.ParseSignInApps(strings.Join(many, ",")); len(apps) != telemetry.MaxSignInApps || len(problems) != 1 {
		t.Errorf("cap: %d entries, %d problems", len(apps), len(problems))
	}
}
