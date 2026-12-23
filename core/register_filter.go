package core

import (
	"slices"

	"github.com/doodlemania2/claviger/tools/search"
)

// Fork-local (security audit 2, A2-7): a restricted register entry (GDPR
// Article 18) reads as empty in a client filter or sort too. Hiding its fields
// in the answer (registerEnrichHook) is not enough: "surname = 'X'" would still
// say yes or no. Rules and superusers are not affected (allowHiddenFields). It
// covers every way to reach the entry: the register itself, a relation, a back
// relation, @collection and realtime filters all resolve through here.

// hidesRestricted reports whether prop of collection must not be used for a
// restricted entry by this resolver. It is false for every collection that is
// not a register, whose queries therefore stay as they are (and use indexes).
func (r *runner) hidesRestricted(collection *Collection, prop string) bool {
	if r.resolver.allowHiddenFields {
		return false
	}

	cfg := restrictedConfigFor(r.resolver.app, collection)
	if cfg == nil {
		return false
	}

	name, _, err := splitModifier(prop)

	return err != nil || !slices.Contains(RegisterRedactedFields(cfg), name)
}

// maskRestricted makes the resolved value NULL for a restricted entry.
func (r *runner) maskRestricted(collection *Collection, prop string, result *search.ResolverResult) *search.ResolverResult {
	if !r.hidesRestricted(collection, prop) {
		return result
	}

	mask := func(alias, identifier string) string {
		return "(CASE WHEN [[" + alias + ".restricted]] = " + boolSQL(r.resolver.app, true) + " THEN NULL ELSE " + identifier + " END)"
	}

	result.Identifier = mask(r.activeTableAlias, result.Identifier)
	if result.MultiMatchSubQuery != nil {
		result.MultiMatchSubQuery.ValueIdentifier = mask(r.multiMatchActiveTableAlias, result.MultiMatchSubQuery.ValueIdentifier)
	}

	return result
}

// restrictedJoin returns the extra join condition that stops a relation field
// of a restricted entry (the row of alias) from being followed.
func (r *runner) restrictedJoin(collection *Collection, prop, alias string) string {
	if !r.hidesRestricted(collection, prop) {
		return ""
	}

	return " AND ([[" + alias + ".restricted]] IS NULL OR [[" + alias + ".restricted]] = " + boolSQL(r.resolver.app, false) + ")"
}
