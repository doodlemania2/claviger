package core

import "github.com/doodlemania2/claviger/tools/types"

// ConsentOwnRule is the list/view rule of _consents and _consentEvents: a
// person reads the rows whose subject is their own user. The subject is an
// untyped text id (a user or a household member), and a client may choose the
// id of an account it creates, so the type must be part of the rule.
const ConsentOwnRule = `@request.auth.id != "" && subjectType = "user" && subject = @request.auth.id`

// UpgradeConsentOwnRules rewrites the list and view rules of _consents and
// _consentEvents to ConsentOwnRule on installs that ran the original consents
// migration (TDP-1047 M5). These are system collections, whose rules the normal
// save refuses to change, so it saves without validation. It returns how many
// rules it changed and is a no-op on a database that already has the new text
// or has no consent collections.
func UpgradeConsentOwnRules(app App) (int, error) {
	changed := 0

	for _, name := range []string{CollectionNameConsents, CollectionNameConsentEvents} {
		col, err := app.FindCollectionByNameOrId(name)
		if err != nil {
			continue // no organizations model, nothing to fix
		}

		n := 0
		if col.ListRule == nil || *col.ListRule != ConsentOwnRule {
			col.ListRule = types.Pointer(ConsentOwnRule)
			n++
		}
		if col.ViewRule == nil || *col.ViewRule != ConsentOwnRule {
			col.ViewRule = types.Pointer(ConsentOwnRule)
			n++
		}

		if n == 0 {
			continue
		}

		if err := app.SaveNoValidate(col); err != nil {
			return changed, err
		}

		changed += n
	}

	return changed, nil
}
