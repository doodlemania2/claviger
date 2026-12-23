package apis_test

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/doodlemania2/claviger/core"
)

// Security audit 2, A2-7: the content of a restricted register entry must not be
// readable one yes/no question at a time through a filter, whichever way the
// filter reaches the entry.
func TestA2RestrictedRegisterEntryIsNoFilterOracle(t *testing.T) {
	t.Parallel()

	env := newRegisterEnv(t, 1)
	id := env.finalDraft("Smith")
	open := env.finalDraft("Jones")

	public := ""
	baptisms, err := env.app.FindCollectionByNameOrId("baptisms")
	orgMust(t, err)

	links := core.NewBaseCollection("a2_links")
	links.ListRule = &public
	links.Fields.Add(&core.RelationField{Name: "entry", CollectionId: baptisms.Id, MaxSelect: 1})
	orgMust(t, env.app.Save(links))
	row := core.NewRecord(links)
	row.Set("entry", id)
	orgMust(t, env.app.Save(row))

	if status, body := env.do(http.MethodPost, "/api/registers/baptisms/"+id+"/restrict",
		map[string]any{"reason": "Art 18 request"}, env.fresh("carol")); status != http.StatusOK {
		t.Fatalf("restrict: %d %v", status, body)
	}

	total := func(token, collection, filter string) float64 {
		t.Helper()

		status, body := env.do(http.MethodGet, "/api/collections/"+collection+"/records?filter="+url.QueryEscape(filter), nil, token)
		n, ok := body["totalItems"].(float64)
		if status != http.StatusOK || !ok {
			t.Fatalf("%s: %d %v", filter, status, body)
		}

		return n
	}

	bob := env.plain("bob")
	self := "id = '" + id + "' && "

	for name, q := range map[string]struct{ collection, hit, miss string }{
		"direct":         {"baptisms", self + "surname ~ 'Smi%'", self + "surname ~ 'Jon%'"},
		"negated":        {"baptisms", self + "surname != 'Jones'", self + "surname != 'Smith'"},
		"lower":          {"baptisms", self + "surname:lower = 'smith'", self + "surname:lower = 'jones'"},
		"relation":       {"a2_links", "entry.surname = 'Smith'", "entry.surname = 'Jones'"},
		"back relation":  {"a2_links", "entry.a2_links_via_entry.entry.surname ?= 'Smith'", "entry.a2_links_via_entry.entry.surname ?= 'Jones'"},
		"through a join": {"baptisms", self + "a2_links_via_entry.entry.surname ?= 'Smith'", self + "a2_links_via_entry.entry.surname ?= 'Jones'"},
	} {
		if hit, miss := total(bob, q.collection, q.hit), total(bob, q.collection, q.miss); hit != miss {
			t.Errorf("%s: an admin who may not reveal the entry learns its surname: hit=%v miss=%v", name, hit, miss)
		}
	}

	// @collection is refused in a client filter altogether
	if status, _ := env.do(http.MethodGet, "/api/collections/a2_links/records?filter="+
		url.QueryEscape("@collection.baptisms.surname ?= 'Smith'"), nil, bob); status != http.StatusForbidden {
		t.Errorf("@collection: %d", status)
	}

	// an open entry and a superuser are not affected
	if n := total(bob, "baptisms", "id = '"+open+"' && surname = 'Jones'"); n != 1 {
		t.Errorf("open entry: %v", n)
	}
	if n := total(auditSuperuserToken, "baptisms", self+"surname = 'Smith'"); n != 1 {
		t.Errorf("superuser: %v", n)
	}
	if n := total(bob, "baptisms", "id = '"+id+"'"); n != 1 {
		t.Errorf("the entry itself must stay listed: %v", n)
	}
}

// Sorting is the same oracle: the place of the entry gives its surname away.
func TestA2RestrictedRegisterEntryIsNoSortOracle(t *testing.T) {
	t.Parallel()

	env := newRegisterEnv(t, 1)
	first := env.finalDraft("Aaa")
	env.finalDraft("Mmm")
	last := env.finalDraft("Zzz")

	for _, id := range []string{first, last} {
		if status, body := env.do(http.MethodPost, "/api/registers/baptisms/"+id+"/restrict",
			map[string]any{"reason": "Art 18 request"}, env.fresh("carol")); status != http.StatusOK {
			t.Fatalf("restrict: %d %v", status, body)
		}
	}

	position := func(id, sort string) int {
		t.Helper()

		_, body := env.do(http.MethodGet, "/api/collections/baptisms/records?sort="+url.QueryEscape(sort), nil, env.plain("bob"))
		items, _ := body["items"].([]any)
		for i, it := range items {
			if it.(map[string]any)["id"] == id {
				return i
			}
		}
		t.Fatalf("%s is not listed: %v", id, body)

		return -1
	}

	// with the surnames hidden the id decides, whichever way the surname sorts
	if (position(first, "surname,id") < position(last, "surname,id")) != (position(first, "-surname,id") < position(last, "-surname,id")) {
		t.Error("the sort order gives the surnames of restricted entries away")
	}
}
