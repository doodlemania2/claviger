package core

import (
	"fmt"
	"time"

	validation "ganigeorgiev.com/pocketbase/ozzo-validation/v4"
	"github.com/doodlemania2/claviger/tools/types"
)

// Fork-local: the pickup list's rule text and the pickup checks of a release,
// kept apart from checkin.go and checkin_session.go to hold their size caps.

// pickupWriteRule is the write rule of the pickup list: an active guardian of
// the household, or an owner or admin of adminOrgField. The current text judges
// the admin against the household's own org ("household.org"); the row's own
// org field is client-submitted when the rule runs, so it proves nothing
// (security audit M1). The legacy text ("org") is kept only so the migration
// can recognise it.
func pickupWriteRule(adminOrgField string) string {
	admins := OrgMemberRule(adminOrgField, OrgRoleOwner, OrgRoleAdmin)

	return fmt.Sprintf(`@request.auth.id != "" && ((%s) || (%s))`, HouseholdGuardianRule("household"), admins)
}

// UpgradePickupAuthRules rewrites the create, update and delete rules of an
// installed pickup collection that still carry the text generated before the
// admin clause was judged against the household's org. A rule somebody edited
// is left alone. It returns the number of rules changed.
func UpgradePickupAuthRules(app App) (int, error) {
	col, err := app.FindCollectionByNameOrId(PickupAuthCollection)
	if err != nil {
		return 0, nil
	}

	oldRule, newRule := pickupWriteRule("org"), pickupWriteRule("household.org")
	changed := 0

	for name, r := range map[string]**string{"createRule": &col.CreateRule, "updateRule": &col.UpdateRule, "deleteRule": &col.DeleteRule} {
		switch {
		case *r != nil && **r == oldRule:
			*r = types.Pointer(newRule)
			changed++
		case *r != nil && **r != newRule:
			// somebody edited it: not ours to rewrite, but the old hole may remain
			app.Logger().Warn("pickup authorization rule is not the legacy text and was left alone; check that it judges the admin against household.org",
				"collection", col.Name, "rule", name)
		}
	}

	if changed == 0 {
		return 0, nil
	}

	return changed, app.SaveNoValidate(col)
}

// checkinPickupInOrg returns the child's authorized pickup for the user, or nil
// when there is none or it belongs to another org than the session's.
func checkinPickupInOrg(app App, s *Record, userId string, now time.Time) *Record {
	a := CheckinAuthorizedPickup(app, s.GetString("child"), userId, now)
	if a == nil || a.GetString("org") != s.GetString("org") {
		return nil
	}

	return a
}

// pickupOrgThenNext refuses a submitted org that is not the household's (it is
// not rewritten: the create rule has already been judged on that value), sets
// the org and continues the hook chain.
func pickupOrgThenNext(e *RecordEvent, r, h *Record) error {
	if o := r.GetString("org"); o != "" && o != h.GetString("org") {
		return validation.Errors{"org": validation.NewError("validation_invalid_org", "The org must be the household's org.")}
	}

	r.Set("org", h.GetString("org"))

	return e.Next()
}
