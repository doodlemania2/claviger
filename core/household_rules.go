package core

import (
	"fmt"

	validation "ganigeorgiev.com/pocketbase/ozzo-validation/v4"
)

// Fork-local (Claviger #80, 80-2): rule snippets for households.
//
// There is no `isGuardianOf()` helper (the rule resolver is upstream's and
// stays untouched). The rules are plain filter syntax that walks the back
// relation `_householdMembers_via_household`, the form that
// docs/specs/80-88-congregations.md 2.3 ran.
//
// Back relations are multi-valued, so every comparison uses `?=`. Conditions
// that share the path prefix are evaluated on the SAME member row, which is
// what makes "I am an active guardian of this household" mean one row.
//
// Apps' own collections that describe a person carry a relation `member` to
// _householdMembers and a copy `household` (a relation to _households). The
// copy keeps the rules to one hop. BindHouseholdCopy keeps it in step.

// householdBackRel is the back relation from a household to its member rows.
func householdBackRel(field string) string {
	if field == "" {
		return "_householdMembers_via_household"
	}

	return field + "._householdMembers_via_household"
}

// HouseholdRuleOpts names the relations of a collection that describes a person.
type HouseholdRuleOpts struct {
	// Household is the relation to _households (the copy). Default "household".
	Household string
	// Member is the relation to _householdMembers. Default "member". Set it to
	// "-" for the _householdMembers collection itself, where the row is the person.
	Member string
}

func (o HouseholdRuleOpts) household() string {
	if o.Household == "" {
		return "household"
	}

	return o.Household
}

func (o HouseholdRuleOpts) member() string {
	if o.Member == "" {
		return "member"
	}

	return o.Member
}

// path returns the prefix for the person's attributes.
func (o HouseholdRuleOpts) person(attr string) string {
	if o.member() == "-" {
		return attr
	}

	return o.member() + "." + attr
}

// HouseholdMemberRule is the condition "the authenticated user is an active
// member of the household" (a login on one of its active member rows).
func HouseholdMemberRule(field string) string {
	p := householdBackRel(field)

	return fmt.Sprintf(`@request.auth.id != "" && %s.user ?= @request.auth.id && %s.status ?= "active"`, p, p)
}

// HouseholdGuardianRule is rule M of the spec: "I am an active guardian in
// this record's household". Minors cannot be guardians (the model hook
// refuses it), so the flag alone is enough.
func HouseholdGuardianRule(field string) string {
	p := householdBackRel(field)

	return fmt.Sprintf(`@request.auth.id != "" && %s.user ?= @request.auth.id && %s.guardian ?= true && %s.status ?= "active"`, p, p, p)
}

// HouseholdPersonReadRule lets household members read a record about a person,
// and the person themselves when they have a login.
func HouseholdPersonReadRule(opts HouseholdRuleOpts) string {
	return fmt.Sprintf(`@request.auth.id != "" && ((%s) || %s = @request.auth.id)`,
		HouseholdMemberRule(opts.household()), opts.person("user"))
}

// HouseholdGuardianWriteRule lets an active guardian write a record about a
// MINOR of the household. It ends at graduation (isMinor turns false) and when
// the guardian is removed, with no job: the rule reads live. The member must
// belong to the household named on the record.
func HouseholdGuardianWriteRule(opts HouseholdRuleOpts) string {
	rule := fmt.Sprintf(`@request.auth.id != "" && %s && %s = true`, HouseholdGuardianRule(opts.household()), opts.person("isMinor"))

	if opts.member() != "-" {
		rule += fmt.Sprintf(` && %s = %s`, opts.person("household"), opts.household())
	}

	return rule
}

// HouseholdStaffRule is the condition "the user is staff of the org at field":
// an owner or admin, or a member tagged "registrar".
func HouseholdStaffRule(orgField string) string {
	return householdStaffRule(orgField, false)
}

func householdStaffRule(orgField string, legacy bool) string {
	tag, _ := orgTagRule(orgField, HouseholdRegistrarTag, legacy)

	return fmt.Sprintf(`(%s) || (%s && %s._orgMembers_via_org.role ?= "%s")`,
		OrgMemberRule(orgField, OrgRoleOwner, OrgRoleAdmin), tag, orgField, OrgRoleMember)
}

// HouseholdRuleSet is the preset for an app collection about people: household
// members (and the person) read; an active guardian writes while the person is
// a minor, and cannot move the record to another person. Delete follows write.
func HouseholdRuleSet(opts HouseholdRuleOpts) OrgRuleSet {
	read := HouseholdPersonReadRule(opts)
	write := HouseholdGuardianWriteRule(opts)

	update := write + householdNoMoveRule(opts)

	return OrgRuleSet{List: &read, View: &read, Create: &write, Update: &update, Delete: &write}
}

// householdNoMoveRule keeps an update from naming another person or household:
// the write rule looks at the stored row only, so without it a guardian could
// turn a record about their own child into one about somebody else's.
func householdNoMoveRule(opts HouseholdRuleOpts) string {
	fields := []string{opts.household()}
	if opts.member() != "-" {
		fields = append(fields, opts.member())
	}

	var rule string
	for _, f := range fields {
		rule += fmt.Sprintf(` && (@request.body.%s:isset = false || @request.body.%s = %s)`, f, f, f)
	}

	return rule
}

// householdRules returns the list and view rules of the two system collections:
// the people of the household (active rows with a login), and the staff of the
// household's org. A person with a login also reads their own row.
func householdRules() (households, members string) { return householdRulesFor(false) }

func householdRulesFor(legacy bool) (households, members string) {
	households = fmt.Sprintf(`@request.auth.id != "" && ((%s) || (%s))`,
		HouseholdMemberRule(""), householdStaffRule("org", legacy))
	members = fmt.Sprintf(`@request.auth.id != "" && (user = @request.auth.id || (%s) || (%s))`,
		HouseholdMemberRule("household"), householdStaffRule("household.org", legacy))

	return households, members
}

// HouseholdRules returns the list/view rules of _households and
// _householdMembers (used by the migration and the docs).
func HouseholdRules() (households, members string) { return householdRules() }

// BindHouseholdCopy keeps the `household` copy of an app collection in step:
// on every validation it is set to the household of the `member`. Without it a
// guardian of one household could write a record naming their household and
// another household's child. opts.Member must name a relation to
// _householdMembers (not "-").
func BindHouseholdCopy(app App, collection string, opts HouseholdRuleOpts) {
	app.OnRecordValidate(collection).BindFunc(func(e *RecordEvent) error {
		// a record stays about the person it was made for: an update rule sees the
		// stored member only, so a guardian could move it to another family's child
		changed, err := householdPersonChanged(e.App, e.Record, opts.member())
		if err != nil {
			return err
		}

		if changed {
			return validation.Errors{opts.member(): validation.NewError("validation_immutable", "The person of a record cannot change.")}
		}

		if id := e.Record.GetString(opts.member()); id != "" {
			if m, err := e.App.FindRecordById(CollectionNameHouseholdMembers, id); err == nil {
				e.Record.Set(opts.household(), m.GetString("household"))
			}
		}

		return e.Next()
	})
}

// householdPersonChanged reports whether record, already saved with a person,
// now names another one. It reads the stored row: Original() of a record that
// was created and saved again in the same process does not have it.
func householdPersonChanged(app App, record *Record, field string) (bool, error) {
	if record.IsNew() {
		return false, nil
	}

	stored, err := app.FindRecordById(record.Collection(), record.Id)
	if err != nil {
		return false, err
	}

	before := stored.GetString(field)

	return before != "" && before != record.GetString(field), nil
}
