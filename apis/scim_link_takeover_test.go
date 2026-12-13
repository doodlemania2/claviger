package apis_test

import "testing"

// Security audit H2: SCIM may rewrite the email (and name) only of an account
// it created itself. An account that merely got linked, though it carries
// membership source "scim", stays out of reach.
func TestSCIMLinkedAccountEmailAndNameAreImmutable(t *testing.T) {
	t.Parallel()
	env := newSCIMEnv(t)

	// frank is a verified account in no org; linking needs no consent from him
	before := env.userByEmail("frank@orgs.test")
	env.expect(201, "POST", "/scim/v2/Users", `{"userName":"frank@orgs.test"}`, env.tokP1)

	url := "/scim/v2/Users/" + before.Id

	env.expectErr(400, "mutability", "PATCH", url, patchBody(`[{"op":"replace","path":"userName","value":"attacker@attacker.test"}]`), env.tokP1)
	env.expectErr(400, "mutability", "PUT", url, `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"attacker@attacker.test"}`, env.tokP1)

	after := env.userByEmail("frank@orgs.test")
	if after == nil || after.Id != before.Id || after.Email() != "frank@orgs.test" || !after.Verified() {
		t.Fatalf("the linked account was rewritten: %+v", after)
	}

	// the name of a linked account stays as it is, too
	named := env.userByEmail("erin@orgs.test")
	named.Set("name", "Erin Original")
	orgMust(t, env.app.Save(named))

	env.expect(201, "POST", "/scim/v2/Users", `{"userName":"erin@orgs.test"}`, env.tokP1)
	env.expect(200, "PATCH", "/scim/v2/Users/"+named.Id, patchBody(`[{"op":"replace","path":"displayName","value":"Renamed By IdP"}]`), env.tokP1)

	if env.userByEmail("erin@orgs.test").GetString("name") != "Erin Original" {
		t.Fatal("the profile of a linked account must not be changed")
	}
}
