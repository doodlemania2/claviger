package core_test

import (
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
	"github.com/doodlemania2/claviger/tools/search"
)

// The CASE wrapper of restricted register entries stops the use of an index, so
// no other collection may get it, a "restricted" field of its own included.
func TestA2OnlyRegistersGetTheRestrictedWrapper(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	col := core.NewBaseCollection("a2_plain")
	col.Fields.Add(&core.TextField{Name: "surname"}, &core.BoolField{Name: "restricted"})
	if err := app.Save(col); err != nil {
		t.Fatal(err)
	}

	resolver := core.NewRecordFieldResolver(app, col, nil, false)
	expr, err := search.FilterData("surname = 'Smith'").BuildExpr(resolver)
	if err != nil {
		t.Fatal(err)
	}

	if sql := app.RecordQuery(col).AndWhere(expr).Build().SQL(); strings.Contains(sql, "CASE") {
		t.Errorf("an ordinary collection is wrapped: %s", sql)
	}
}
