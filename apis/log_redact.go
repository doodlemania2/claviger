package apis

import (
	"net/url"
	"sort"
	"strings"
)

// redactedValue replaces the value of a sensitive query parameter in logged URLs.
const redactedValue = "REDACTED"

// logRedactedParams lists the query (and fragment) parameters whose values must
// never reach the request log or the OTLP export, whatever the route. Names are
// compared case-insensitively. An ID token, an authorization code or a login
// hint carries credentials or personal data (email, name).
var logRedactedParams = map[string]struct{}{
	"id_token_hint":   {},
	"token":           {},
	"access_token":    {},
	"refresh_token":   {},
	"code":            {},
	"client_secret":   {},
	"password":        {},
	"passwordconfirm": {},
	"oldpassword":     {},
	"totpcode":        {},
	"otp":             {},
	"id_token":        {},
	"assertion":       {},
	"samlresponse":    {},
	"samlrequest":     {},
	"state":           {},
	"login_hint":      {},
	"sso_code":        {}, // one-time SSO exchange code (sso/flow.go)
	"user_code":       {}, // device-flow code the user types or scans (oidc/device.go)
	"device_code":     {},
	"code_verifier":   {}, // PKCE verifier
}

// logRedactedPathPrefixes lists the hosted routes that carry a secret in the
// path segment right after the prefix: the emailed account links and the
// organisation invitation link. The segment is replaced, the rest is kept.
// Prefixes are matched anywhere in the string so a full Referer URL and an
// admin UI hash route (/_/#/auth/confirm-password-reset/<jwt>) are covered too.
var logRedactedPathPrefixes = func() []string {
	prefixes := make([]string, 0, 1+len(accountPageKinds))
	prefixes = append(prefixes, "/orgs/invite/")

	for kind := range accountPageKinds {
		prefixes = append(prefixes, "/auth/"+kind+"/")
	}

	sort.Strings(prefixes)

	return prefixes
}()

// redactPathTokens replaces the secret segment after every known prefix.
func redactPathTokens(s string) string {
	for _, prefix := range logRedactedPathPrefixes {
		var sb strings.Builder
		rest := s
		for {
			i := strings.Index(rest, prefix)
			if i < 0 {
				break
			}
			end := i + len(prefix)
			sb.WriteString(rest[:end])
			rest = rest[end:]
			seg := len(rest)
			if j := strings.IndexAny(rest, "/?#&"); j >= 0 {
				seg = j
			}
			if seg > 0 {
				sb.WriteString(redactedValue)
			}
			rest = rest[seg:]
		}
		if sb.Len() > 0 {
			sb.WriteString(rest)
			s = sb.String()
		}
	}

	return s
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
	sb.WriteString(redactPathTokens(path))
	if hasQuery {
		sb.WriteByte('?')
		sb.WriteString(redactParamList(query))
	}
	if hasFragment {
		sb.WriteByte('#')
		// an implicit-flow response puts id_token=... in the fragment
		sb.WriteString(redactParamList(redactPathTokens(fragment)))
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
