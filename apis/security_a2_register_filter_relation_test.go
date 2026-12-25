package apis_test

import (
	"net/http"
	"net/url"
	"testing"

	"ganigeorgiev.com/pocketbase/dbx"

	"github.com/doodlemania2/claviger/core"
)

// Security audit 2, A2-7, the other direction: a filter must not follow a
// relation field OF a restricted entry either, not even to the related id.
func TestA2RestrictedRegisterEntryRelationIsNoFilterOracle(t *testing.T) {
	t.Parallel()

	env := newRegisterEnv(t, 1)

	public := ""
	people := core.NewBaseCollection("a2_people")
	people.ListRule, people.ViewRule = &public, &public
	people.Fields.Add(&core.TextField{Name: "title"})
	orgMust(t, env.app.Save(people))
	person := core.NewRecord(people)
	person.Set("title", "Smith")
	orgMust(t, env.app.Save(person))

	baptisms, err := env.app.FindCollectionByNameOrId("baptisms")
	orgMust(t, err)
	baptisms.Fields.Add(&core.RelationField{Name: "sponsor", CollectionId: people.Id, MaxSelect: 1})
	orgMust(t, env.app.Save(baptisms))

	restricted, open := env.finalDraft("Smith"), env.finalDraft("Jones")
	_, err = env.app.NonconcurrentDB().Update("baptisms", dbx.Params{"sponsor": person.Id}, dbx.In("id", restricted, open)).Execute()
	orgMust(t, err)

	if status, body := env.do(http.MethodPost, "/api/registers/baptisms/"+restricted+"/restrict",
		map[string]any{"reason": "Art 18 request"}, env.fresh("carol")); status != http.StatusOK {
		t.Fatalf("restrict: %d %v", status, body)
	}

	bob := env.plain("bob")
	total := func(id, filter string) float64 {
		t.Helper()

		status, body := env.do(http.MethodGet, "/api/collections/baptisms/records?filter="+
			url.QueryEscape("id = '"+id+"' && "+filter), nil, bob)
		n, ok := body["totalItems"].(float64)
		if status != http.StatusOK || !ok {
			t.Fatalf("%s: %d %v", filter, status, body)
		}

		return n
	}

	for name, hit := range map[string]string{
		"a field through the relation": "sponsor.title = 'Smith'",
		"the related id":               "sponsor.id = '" + person.Id + "'",
	} {
		if n := total(open, hit); n != 1 {
			t.Errorf("%s: an open entry must still match, got %v", name, n)
		}

		if n := total(restricted, hit); n != 0 {
			t.Errorf("%s: a restricted entry answers yes", name)
		}
	}
}
