package telemetry

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"

	"go.opentelemetry.io/otel/metric"
)

// SignInAppsEnv names the variable that lists the apps claviger.signins is
// split by, as comma separated key=slug pairs. A key is "client:<OAuth client
// id>" or "collection:<auth collection name or id>":
//
//	CLAVIGER_SIGNIN_APPS=client:abc123=web,client:def456=web,collection:members=portal
//
// The list is the whole set of values the app attribute can take, next to
// [SignInAppOther]: nothing a client sends ever becomes one.
const SignInAppsEnv = "CLAVIGER_SIGNIN_APPS"

const (
	// SignInAppOther is the app of a sign-in that matches no entry of the list.
	SignInAppOther = "other"

	// MaxSignInApps caps the entries of the list, and with it the number of series.
	MaxSignInApps = 64

	maxSignInAppKey = 255

	signInKeyClient     = "client:"
	signInKeyCollection = "collection:"
)

var signInSlug = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// ParseSignInApps reads the [SignInAppsEnv] format. An invalid entry is left
// out and described in problems (by position, never by value); the valid ones
// still count, because a typo must not stop the app or its telemetry.
func ParseSignInApps(raw string) (apps map[string]string, problems []string) {
	apps = map[string]string{}

	for i, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}

		if len(apps) == MaxSignInApps {
			return apps, append(problems, fmt.Sprintf("entry %d and later ignored: more than %d entries", i+1, MaxSignInApps))
		}

		key, slug, err := parseSignInApp(entry)
		if err == nil && apps[key] != "" {
			err = errors.New("the key is already listed")
		}
		if err != nil {
			problems = append(problems, fmt.Sprintf("entry %d ignored: %v", i+1, err))
			continue
		}

		apps[key] = slug
	}

	return apps, problems
}

func parseSignInApp(entry string) (key, slug string, err error) {
	eq := strings.LastIndexByte(entry, '=')
	if eq < 0 {
		return "", "", errors.New("expected key=slug")
	}

	key, slug = strings.TrimSpace(entry[:eq]), strings.TrimSpace(entry[eq+1:])

	kind, id, _ := strings.Cut(key, ":")
	if (kind+":" != signInKeyClient && kind+":" != signInKeyCollection) || id == "" || len(id) > maxSignInAppKey {
		return "", "", errors.New(`the key must be "client:<id>" or "collection:<name or id>"`)
	}

	if !signInSlug.MatchString(slug) {
		return "", "", errors.New("the slug must be 1 to 32 lower case letters, digits or dashes")
	}

	return key, slug, nil
}

// measures are the "is this app doing its job" counters. Their attribute sets
// are built once at start, so recording allocates nothing and cannot create a
// series that was not there from the beginning.
type measures struct {
	signIns   metric.Int64Counter
	codesSent metric.Int64Counter

	apps        map[string]string                    // list key -> slug
	signInAttrs map[string]map[bool]metric.AddOption // slug -> ok -> attributes
	codeAttrs   map[bool]metric.AddOption
}

func resultName(ok bool) string {
	if ok {
		return "ok"
	}
	return "error"
}

func (t *Telemetry) initMeasures(m metric.Meter) error {
	signIns, err := m.Int64Counter("claviger.signins",
		metric.WithUnit("{signin}"),
		metric.WithDescription("Sign-ins finished, by app and result."))
	if err != nil {
		return err
	}

	codesSent, err := m.Int64Counter("claviger.codes.sent",
		metric.WithUnit("{code}"),
		metric.WithDescription("One-time sign-in codes sent by email or text message, by result."))
	if err != nil {
		return err
	}

	apps, problems := ParseSignInApps(os.Getenv(SignInAppsEnv))
	for _, p := range problems {
		fmt.Fprintf(os.Stderr, "[otel] %s: %s\n", SignInAppsEnv, p)
	}

	t.measures = measures{
		signIns: signIns, codesSent: codesSent, apps: apps,
		signInAttrs: map[string]map[bool]metric.AddOption{SignInAppOther: nil},
		codeAttrs:   map[bool]metric.AddOption{},
	}
	for _, slug := range apps {
		t.measures.signInAttrs[slug] = nil
	}

	// adding 0 creates the series, so "no failures" differs from "not reported"
	ctx := context.Background()
	for slug := range t.measures.signInAttrs {
		byResult := map[bool]metric.AddOption{}
		for _, ok := range []bool{true, false} {
			byResult[ok] = metric.WithAttributes(attrString("app", slug), attrString("result", resultName(ok)))
			signIns.Add(ctx, 0, byResult[ok])
		}
		t.measures.signInAttrs[slug] = byResult
	}
	for _, ok := range []bool{true, false} {
		t.measures.codeAttrs[ok] = metric.WithAttributes(attrString("result", resultName(ok)))
		codesSent.Add(ctx, 0, t.measures.codeAttrs[ok])
	}

	return nil
}

func (t *Telemetry) signInApp(keys ...string) string {
	for _, k := range keys {
		if slug := t.measures.apps[k]; slug != "" {
			return slug
		}
	}
	return SignInAppOther
}

// SignInAppOfClient returns the app of an OAuth client id.
func (t *Telemetry) SignInAppOfClient(clientID string) string {
	return t.signInApp(signInKeyClient + clientID)
}

// SignInAppOfCollection returns the app of an auth collection, for a sign-in
// that does not go to an OAuth client.
func (t *Telemetry) SignInAppOfCollection(id, name string) string {
	return t.signInApp(signInKeyCollection+name, signInKeyCollection+id)
}

// RecordSignIn counts one finished sign-in. An app that is not on the list
// counts as [SignInAppOther].
func (t *Telemetry) RecordSignIn(app string, ok bool) {
	if t == nil || t.measures.signIns == nil {
		return
	}
	attrs := t.measures.signInAttrs[app]
	if attrs == nil {
		attrs = t.measures.signInAttrs[SignInAppOther]
	}
	t.measures.signIns.Add(context.Background(), 1, attrs[ok])
}

// RecordCodeSent counts one sign-in code handed to the mail server or the
// text message provider (ok), or refused by it.
func (t *Telemetry) RecordCodeSent(ok bool) {
	if t == nil || t.measures.codesSent == nil {
		return
	}
	t.measures.codesSent.Add(context.Background(), 1, t.measures.codeAttrs[ok])
}
