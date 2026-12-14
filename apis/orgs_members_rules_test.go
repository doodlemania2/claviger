package apis_test

import "testing"

// Security audit L5: the records API shows viewers and members what the
// /members route shows them: active co-members only, and no SCIM externalId.
func TestOrgMembersRecordsAPIHidesSuspendedAndExternalId(t *testing.T) {
	t.Parallel()

	list := "/api/collections/_orgMembers/records?perPage=50"
	sam := `"user":"` + orgUserID("sam") + `"`

	runOrgCases(t, []orgCase{
		{name: "a viewer does not see the suspended member", who: "dave", url: list, status: 200,
			has: []string{`"user":"` + orgUserID("bob") + `"`}, hasNot: []string{sam}},
		{name: "a member does not see the suspended member", who: "carol", url: list, status: 200,
			has: []string{`"user":"` + orgUserID("bob") + `"`}, hasNot: []string{sam}},
		{name: "a viewer cannot view the suspended row", who: "dave", url: "/api/collections/_orgMembers/records/mem00000000000i", status: 404},
		{name: "an admin sees the suspended member", who: "bob", url: list, status: 200, has: []string{sam}},
		{name: "an owner sees the suspended member", who: "alice", url: list, status: 200, has: []string{sam}},
		{name: "the externalId is not in the records API", who: "bob", url: list, status: 200, hasNot: []string{`"externalId"`}},
		{name: "the externalId is not in the records API for a viewer", who: "dave", url: list, status: 200, hasNot: []string{`"externalId"`}},
	})
}
