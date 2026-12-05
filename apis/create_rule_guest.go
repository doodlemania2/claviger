package apis

// Fork-local addition (Claviger #155).

import (
	"net/http"
	"strings"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/inflector"
	"github.com/doodlemania2/claviger/tools/search"
	"github.com/doodlemania2/claviger/tools/security"
)

// GuestCanCreate reports whether an anonymous caller can pass the create rule
// of an auth collection, evaluated the way the records API evaluates it (see
// recordCreate): a nil rule is superusers only (false), "" is open (true), and
// a non-empty rule is run against an empty new record with no auth and no
// submitted data.
//
// That last case is a deliberate approximation. A rule that depends on what the
// guest will type (for example `@request.body.inviteCode = "x"`) cannot be
// decided before the form is filled in, and is answered false: such a
// collection does not advertise sign-up on a hosted page. A rule that fails to
// build or run is false too.
func GuestCanCreate(app core.App, collection *core.Collection) bool {
	if !guestCreateCandidate(collection) {
		return false
	}

	if *collection.CreateRule == "" {
		return true
	}

	return guestPassesCreateRule(app, collection)
}

// guestCreateCandidate: a non-superusers auth collection with a create rule.
func guestCreateCandidate(collection *core.Collection) bool {
	return collection != nil && collection.IsAuth() &&
		collection.Name != core.CollectionNameSuperusers && collection.CreateRule != nil
}

// guestPassesCreateRule runs a non-empty create rule as a guest against an
// empty new record (the records API's create dry run).
func guestPassesCreateRule(app core.App, collection *core.Collection) bool {
	requestInfo := &core.RequestInfo{
		Context: core.RequestInfoContextDefault,
		Method:  http.MethodPost,
		Query:   map[string]string{},
		Headers: map[string]string{},
		Body:    map[string]any{},
	}

	dummyRecord := core.NewRecord(collection)
	dummyRandomPart := "__pb_create__" + security.PseudorandomString(6)
	dummyRecord.Id = "__temp_id__" + dummyRandomPart

	dummyExport, err := dummyRecord.DBExport(app)
	if err != nil {
		return false
	}

	dummyParams := make(dbx.Params, len(dummyExport))
	selects := make([]string, 0, len(dummyExport))

	for k, v := range dummyExport {
		k = inflector.Columnify(k)
		param := "__pb_create__" + k
		dummyParams[param] = v
		selects = append(selects, dummyRecordSelect(app, collection, param, k))
	}

	dummyCollection := *collection
	dummyCollection.Id += dummyRandomPart
	dummyCollection.Name += inflector.Columnify(dummyRandomPart)

	withFrom := "WITH {{" + dummyCollection.Name + "}} as (SELECT " + strings.Join(selects, ",") + ")"
	ruleQuery := app.ConcurrentDB().Select("(1)").PreFragment(withFrom).From(dummyCollection.Name).AndBind(dummyParams)

	resolver := core.NewRecordFieldResolver(app, &dummyCollection, requestInfo, true)

	expr, err := search.FilterData(*dummyCollection.CreateRule).BuildExpr(resolver)
	if err != nil {
		return false
	}

	ruleQuery.AndWhere(expr)

	if err := resolver.UpdateQuery(ruleQuery); err != nil {
		return false
	}

	var exists int

	return ruleQuery.Limit(1).Row(&exists) == nil && exists == 1
}
