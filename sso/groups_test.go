package sso

import (
	"testing"

	"github.com/crewjam/saml"
)

func TestOIDCGroupsState(t *testing.T) {
	overage := map[string]any{
		"_claim_names":   map[string]any{"groups": "src1"},
		"_claim_sources": map[string]any{"src1": map[string]any{"endpoint": "https://graph.example.test/getMemberObjects"}},
	}

	for _, tc := range []struct {
		name, issuer, claim, want string
		claims                    map[string]any
		groups                    int
	}{
		{"listed", "https://idp.test", "groups", GroupsListed, map[string]any{"groups": []any{"a", "b"}}, 2},
		{"a person in no group (Entra and Okta omit the claim)", "https://idp.test", "groups", GroupsAbsent, map[string]any{}, 0},
		{"an empty list", "https://idp.test", "groups", GroupsAbsent, map[string]any{"groups": []any{}}, 0},
		{"Entra overage", "https://login.example.test/t/v2.0", "groups", GroupsOverage, overage, 0},
		{"Entra overage, implicit form", "https://idp.test", "groups", GroupsOverage, map[string]any{"hasgroups": true}, 0},
		{"overage of groups says nothing about app roles", "https://idp.test", "roles", GroupsAbsent, overage, 0},
		{"app roles next to a groups overage", "https://idp.test", "roles", GroupsListed,
			map[string]any{"roles": []any{"Admin"}, "_claim_names": map[string]any{"groups": "src1"}}, 1},
		{"Google", googleIssuer, "groups", GroupsUnsupported, map[string]any{"hd": "example.org"}, 0},
		{"Google, hd of a consumer account", googleIssuer, "hd", GroupsAbsent, map[string]any{}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.claims["sub"] = "s"

			id, err := identityFromClaims(&Connection{Type: typeOIDC, Issuer: tc.issuer, GroupsClaim: tc.claim}, tc.claims)
			if err != nil {
				t.Fatal(err)
			}

			if id.GroupsState != tc.want || len(id.Groups) != tc.groups {
				t.Fatalf("got %q %v, want %q", id.GroupsState, id.Groups, tc.want)
			}
		})
	}
}

func TestSAMLGroupsState(t *testing.T) {
	const entraGroups = "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups"

	assertion := func(names ...string) *saml.Assertion {
		a := &saml.Assertion{Subject: &saml.Subject{NameID: &saml.NameID{Value: "a@example.org"}}}
		st := saml.AttributeStatement{}

		for _, n := range names {
			st.Attributes = append(st.Attributes, saml.Attribute{Name: n, Values: []saml.AttributeValue{{Value: "v"}}})
		}

		a.AttributeStatements = []saml.AttributeStatement{st}

		return a
	}

	for _, tc := range []struct {
		name, attr, want string
		a                *saml.Assertion
	}{
		{"listed", entraGroups, GroupsListed, assertion(entraGroups)},
		{"overage", entraGroups, GroupsOverage, assertion(samlAttrGroupsLink)},
		{"absent", entraGroups, GroupsAbsent, assertion()},
		{"mapped on roles", "http://schemas.microsoft.com/ws/2008/06/identity/claims/role", GroupsAbsent, assertion(samlAttrGroupsLink)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id, err := samlIdentity(samlSettings{GroupsAttribute: tc.attr}, tc.a)
			if err != nil || id.GroupsState != tc.want {
				t.Fatalf("got %+v %v, want %q", id, err, tc.want)
			}
		})
	}
}
