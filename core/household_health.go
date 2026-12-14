package core

import "github.com/doodlemania2/claviger/tools/hook"

// householdHealthFields are shown only to org staff, to an active guardian of
// the household and to the person themself (docs/households.md).
var householdHealthFields = []string{"birthDate", "allergies", "medical"}

// registerHouseholdHealthHook withholds the health fields of a household member
// row from whoever may not read them.
func (app *BaseApp) registerHouseholdHealthHook() {
	// The row rule of _householdMembers admits every active member of the
	// household, so the health fields are withheld per row here (the same
	// decision as the /api/households routes). Fails closed without a request.
	app.OnRecordEnrich(CollectionNameHouseholdMembers).Bind(&hook.Handler[*RecordEnrichEvent]{
		Id: "__pbHouseholdMemberHealth__",
		Func: func(e *RecordEnrichEvent) error {
			if !householdMayReadHealth(e) {
				e.Record.Hide(householdHealthFields...)
			}

			return e.Next()
		},
		Priority: 100,
	})
}

// householdMayReadHealth reports whether the requester may see the birth date,
// allergies and medical notes of the enriched household member row: a
// superuser, the person themself, an active guardian of the household or staff
// of the household's org.
func householdMayReadHealth(e *RecordEnrichEvent) bool {
	info := e.RequestInfo
	if info == nil || info.Auth == nil {
		return false
	}

	if info.Auth.IsSuperuser() {
		return true
	}

	row := e.Record
	if u := row.GetString("user"); u != "" && u == info.Auth.Id {
		return true
	}

	hid := row.GetString("household")

	h, org, err := FindHousehold(e.App, hid)
	if err != nil {
		return false
	}

	actor := NewHouseholdActor(e.App, org, h, info.Auth)
	return actor.Staff || actor.Guardian()
}
