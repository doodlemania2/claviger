package apis

import (
	"net/url"
	"strings"
)

// redactedValue replaces the value of a sensitive query parameter in logged URLs.
const redactedValue = "REDACTED"

// logRedactedParams lists the query (and fragment) parameters whose values must
// never reach the request log or the OTLP export, whatever the route. Names are
// compared case-insensitively. An ID token, an authorization code or a login
// hint carries credentials or personal data (email, name).
var logRedactedParams = map[string]struct{}{
	"id_token_hint": {},
	"token":         {},
	"access_token":  {},
	"refresh_token": {},
	"code":          {},
	"client_secret": {},
	"password":      {},
	"id_token":      {},
	"assertion":     {},
	"samlresponse":  {},
	"samlrequest":   {},
	"state":         {},
	"login_hint":    {},
}

// redactURLForLog returns the request URI (path, query and optional fragment)
// with the value of every sensitive parameter replaced by REDACTED. Parameter
// names, order, repeats and all other parameters are kept as they were.
// Names are percent-decoded before matching so "%69d_token_hint" is caught.
// It works on the raw string, so it also accepts a full URL (the Referer).
func redactURLForLog(uri string) string {
	base, fragment, hasFragment := strings.Cut(uri, "#")
	path, query, hasQuery := strings.Cut(base, "?")

	var sb strings.Builder
	sb.Grow(len(uri))
	sb.WriteString(path)
	if hasQuery {
		sb.WriteByte('?')
		sb.WriteString(redactParamList(query))
	}
	if hasFragment {
		sb.WriteByte('#')
		// an implicit-flow response puts id_token=... in the fragment
		sb.WriteString(redactParamList(fragment))
	}

	return sb.String()
}

func redactParamList(list string) string {
	if !strings.Contains(list, "=") {
		return list
	}

	parts := strings.Split(list, "&")
	for i, part := range parts {
		rawName, _, hasValue := strings.Cut(part, "=")
		if !hasValue {
			continue
		}
		name := rawName
		if decoded, err := url.QueryUnescape(name); err == nil {
			name = decoded
		}
		if _, ok := logRedactedParams[strings.ToLower(strings.TrimSpace(name))]; ok {
			parts[i] = rawName + "=" + redactedValue
		}
	}

	return strings.Join(parts, "&")
}
