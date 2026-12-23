package core

import (
	"context"
	"encoding/json/v2"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// scrubAuditRows scrubs the rows that are about the person and returns how many
// it changed. The LIKE that found them only narrows the search: its wildcards
// and missing boundary also find "joann@x" for "ann@x" (audit 2, A2-10).
func scrubAuditRows(app App, ctx context.Context, rows []*Record, ids, needles []string, byRow map[string][]string) (int, error) {
	n := 0

	for _, r := range rows {
		if !auditRowConcerns(r, ids, needles, byRow) {
			continue
		}

		changed, err := scrubAuditRow(app, ctx, r, ids)
		if err != nil {
			return n, err
		}

		if changed {
			n++
		}
	}

	return n, nil
}

// auditRowConcerns reports whether an audit entry is about the erased person:
// by its actor or target, or because before, after or meta name one of the
// needles (ids and email addresses) as a whole, not as a part of a longer
// address or id. The scrub cannot be undone, so an entry about somebody else
// must never pass.
func auditRowConcerns(r *Record, ids, needles []string, rows map[string][]string) bool {
	actor, target := r.GetString("actorId"), r.GetString("targetId")

	if slices.Contains(ids, actor) || slices.Contains(ids, target) || slices.Contains(rows[r.GetString("targetCollection")], target) {
		return true
	}

	for _, column := range []string{"before", "after", "meta"} {
		raw := r.GetString(column)

		var decoded any
		if json.Unmarshal([]byte(raw), &decoded) != nil {
			decoded = raw
		}

		if auditValueNames(decoded, needles) {
			return true
		}
	}

	return false
}

func auditValueNames(v any, needles []string) bool {
	switch t := v.(type) {
	case string:
		return slices.ContainsFunc(needles, func(n string) bool { return namesWhole(t, n) })
	case []any:
		return slices.ContainsFunc(t, func(e any) bool { return auditValueNames(e, needles) })
	case map[string]any:
		for k, e := range t {
			if auditValueNames(k, needles) || auditValueNames(e, needles) {
				return true
			}
		}
	}

	return false
}

// namesWhole reports whether text holds needle (in any letter case) with
// nothing around it that would make it part of a longer address or id.
func namesWhole(text, needle string) bool {
	text, needle = strings.ToLower(text), strings.ToLower(needle)
	if needle == "" {
		return false
	}

	address := strings.Contains(needle, "@")

	for from := 0; ; {
		i := strings.Index(text[from:], needle)
		if i < 0 {
			return false
		}

		start, end := from+i, from+i+len(needle)
		if !joinsLeft(text[:start], address) && !joinsRight(text[end:], address) {
			return true
		}

		from = start + 1
	}
}

// joinsLeft reports whether before ends in the middle of the same address or id.
// "=", "/", "?" and "&" are legal in an address but in practice end a URL part,
// and an apostrophe counts only inside a name (o'brien@), not as a quote.
func joinsLeft(before string, address bool) bool {
	c, size := utf8.DecodeLastRuneInString(before)

	switch {
	case before == "":
		return false
	case unicode.IsLetter(c) || unicode.IsDigit(c) || c == '_':
		return true
	case address && c == '\'':
		prev, _ := utf8.DecodeLastRuneInString(before[:len(before)-size])
		return unicode.IsLetter(prev)
	}

	return address && strings.ContainsRune("!#$%*+-^~.", c)
}

// joinsRight: more of a domain or id. A dot or a hyphen counts only when more
// follows it (the end of a sentence does not).
func joinsRight(after string, address bool) bool {
	if address {
		after = strings.TrimLeft(after, ".-")
	}

	c, _ := utf8.DecodeRuneInString(after)

	return after != "" && (unicode.IsLetter(c) || unicode.IsDigit(c) || c == '_')
}
