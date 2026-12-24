package dialect

import (
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/tools/dbutils"
)

// The uniqueness a portable index asks for has to hold on MySQL too: over the
// whole value of a text column, without regard to case where asked, and only
// for the rows that a partial index names.
func TestMySQLIndexKeepsTheUniqueness(t *testing.T) {
	d := mysqlDialect{}
	types := mysqlColumnTypes{"body": "text", "meta": "json", "name": "varchar"}

	for name, tc := range map[string]struct {
		unique bool
		where  string
		col    dbutils.IndexColumn
		want   string
	}{
		"plain":              {col: dbutils.IndexColumn{Name: "name", Sort: "desc"}, want: "`name` DESC"},
		"unique":             {unique: true, col: dbutils.IndexColumn{Name: "name"}, want: "`name`"},
		"text":               {col: dbutils.IndexColumn{Name: "body"}, want: "`body`(191)"},
		"unique text":        {unique: true, col: dbutils.IndexColumn{Name: "body"}, want: "((SHA2(`body`, 256)))"},
		"unique partial":     {unique: true, where: "`name` != ''", col: dbutils.IndexColumn{Name: "name"}, want: "((CASE WHEN `name` != '' THEN `name` END))"},
		"unique case folded": {unique: true, col: dbutils.IndexColumn{Name: "name", Collate: "nocase"}, want: "((SHA2(LOWER(`name`), 256)))"},
		"json":               {col: dbutils.IndexColumn{Name: "meta"}, want: "((CAST(`meta` AS CHAR(191))))"},
		"expression":         {col: dbutils.IndexColumn{Name: "lower(name)"}, want: "((CAST(lower(name) AS CHAR(191))))"},
	} {
		if got, _ := d.indexKey(types, tc.unique, tc.where, tc.col); got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}

	// MySQL compares JSON as JSON: the condition has to compare the text
	if got := types.textOfJSON("`meta` != '[]' AND name != ''"); got != "CAST(`meta` AS CHAR) != '[]' AND name != ''" {
		t.Errorf("condition: %s", got)
	}

	if !types.isJSON("META") || !types.isText("Body") || types.isText("name") {
		t.Error("column types are matched without regard to case")
	}
}

func TestMySQLCreateIndex(t *testing.T) {
	d := mysqlDialect{}

	idx := dbutils.ParseIndex("CREATE UNIQUE INDEX `i` ON `t` (`a`, `b`) WHERE `a` != ''")
	got, err := BuildIndexFor(d, nil, idx)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.HasPrefix(got, "CREATE UNIQUE INDEX `i` ON `t` (((CASE WHEN `a` != '' THEN `a` END)), ((CASE") ||
		!strings.Contains(got, " COMMENT 'CREATE UNIQUE INDEX") || !strings.Contains(got, "''''") {
		t.Errorf("%s", got)
	}

	if got := d.BuildIndex(dbutils.Index{}); got != "" {
		t.Errorf("an invalid index: %s", got)
	}

	// too long for a comment: left out instead of cut
	long := dbutils.ParseIndex("CREATE INDEX `i` ON `t` (`a`) WHERE `a` != '" + strings.Repeat("x", 1100) + "'")
	if strings.Contains(d.BuildIndex(long), "COMMENT") {
		t.Error("a cut definition was kept")
	}

	// a dialect that does not ask the database for types renders on its own
	if got, err := BuildIndexFor(sqliteDialect{}, nil, idx); err != nil || got != (sqliteDialect{}).BuildIndex(idx) {
		t.Errorf("SQLite: %s %v", got, err)
	}
}

func TestSelfSubquery(t *testing.T) {
	if got := SelfSubquery(mysqlDialect{}, "id", "SELECT id FROM t"); got != "(SELECT `id` FROM (SELECT DISTINCT `id` FROM (SELECT id FROM t) AS `_self0`) AS `_self`)" {
		t.Errorf("MySQL: %s", got)
	}

	if got := SelfSubquery(sqliteDialect{}, "id", "SELECT id FROM t"); got != "(SELECT id FROM t)" {
		t.Errorf("SQLite: %s", got)
	}
}
