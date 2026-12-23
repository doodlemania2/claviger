package dialect

// The MySQL CREATE INDEX of a portable index (issue #106), see the file comment
// of mysql.go for what has to be emulated and how.

import (
	"regexp"
	"strconv"
	"strings"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/tools/dbutils"
)

// IndexBuilder is implemented by dialects whose CREATE INDEX depends on the
// types of the indexed columns (they are read from the database).
type IndexBuilder interface {
	BuildIndexOn(db dbx.Builder, idx dbutils.Index) (string, error)
}

// BuildIndexFor renders idx for d, asking the database for the column types
// when the dialect needs them.
func BuildIndexFor(d Dialect, db dbx.Builder, idx dbutils.Index) (string, error) {
	if b, ok := d.(IndexBuilder); ok {
		return b.BuildIndexOn(db, idx)
	}
	return d.BuildIndex(idx), nil
}

// BuildIndex renders the portable index without knowing the column types: a
// plain CREATE INDEX with backtick quoted identifiers (COLLATE NOCASE becomes
// a LOWER() expression key). See [mysqlDialect.BuildIndexOn] for the version
// that the app uses.
func (d mysqlDialect) BuildIndex(idx dbutils.Index) string {
	sql, _ := d.BuildIndexOn(nil, idx)
	return sql
}

const mysqlMaxPrefix = 191

var mysqlIdentRe = regexp.MustCompile("^`?([A-Za-z0-9_$]+)`?$")

// mysqlColumnTypes are the data types of the columns of a table by lower case name.
type mysqlColumnTypes map[string]string

func readMySQLColumnTypes(db dbx.Builder, table string) mysqlColumnTypes {
	types := mysqlColumnTypes{}
	if db == nil {
		return types
	}

	rows := []struct {
		Name string `db:"name"`
		Type string `db:"type"`
	}{}
	_ = db.NewQuery(`SELECT COLUMN_NAME AS name, DATA_TYPE AS type FROM information_schema.COLUMNS
		WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = {:table}`).
		Bind(dbx.Params{"table": table}).All(&rows)
	for _, r := range rows {
		types[strings.ToLower(r.Name)] = strings.ToLower(r.Type)
	}

	return types
}

// isText reports whether the column can only be indexed with a prefix key.
func (types mysqlColumnTypes) isText(col string) bool {
	switch types[strings.ToLower(col)] {
	case "text", "tinytext", "mediumtext", "longtext", "json", "blob", "longblob":
		return true
	}
	return false
}

// isJSON reports whether the column is a JSON one, which only an expression can index.
func (types mysqlColumnTypes) isJSON(col string) bool {
	return types[strings.ToLower(col)] == "json"
}

// textOfJSON makes a WHERE compare the text of the JSON columns, like SQLite
// does: MySQL compares a JSON column with a string as a JSON value (an array
// is never equal to '[]').
func (types mysqlColumnTypes) textOfJSON(where string) string {
	if where == "" {
		return ""
	}
	for col, typ := range types {
		if typ == "json" {
			where = regexp.MustCompile("(?i)`?\\b"+regexp.QuoteMeta(col)+"\\b`?").ReplaceAllString(where, "CAST(`"+col+"` AS CHAR)")
		}
	}
	return where
}

// BuildIndexOn is the MySQL CREATE INDEX of a portable index, see the file
// comment. db may be nil, then every column is taken for a non text one.
func (d mysqlDialect) BuildIndexOn(db dbx.Builder, idx dbutils.Index) (string, error) {
	if !idx.IsValid() {
		return "", nil
	}

	types := readMySQLColumnTypes(db, idx.TableName)
	where := types.textOfJSON(strings.TrimSpace(idx.Where))

	var keys []string
	for _, col := range idx.Columns {
		if strings.TrimSpace(col.Name) == "" {
			continue
		}

		key, plain := d.indexKey(types, idx.Unique, where, col)

		// WHERE email = ... cannot use a hash: lead with the text itself (a prefix
		// key). The rows are still told apart by the hash of the whole value.
		if len(keys) == 0 && idx.Unique && types.isText(plain) && !types.isJSON(plain) {
			keys = append(keys, d.QuoteIdent(plain)+"("+strconv.Itoa(mysqlMaxPrefix)+")")
		}

		keys = append(keys, key)
	}

	unique := ""
	if idx.Unique {
		unique = "UNIQUE "
	}

	sql := "CREATE " + unique + "INDEX " + d.QuoteIdent(idx.IndexName) + " ON " + d.QuoteIdent(idx.TableName) +
		" (" + strings.Join(keys, ", ") + ")"

	return sql + mysqlIndexComment(idx), nil
}

// mysqlIndexComment keeps the portable definition in the comment of the index,
// so that TableIndexes can return exactly what the collection stored (the keys
// are rewritten and cannot be turned back).
func mysqlIndexComment(idx dbutils.Index) string {
	portable := idx.Build()
	if portable == "" || len(portable) > 1000 {
		return ""
	}
	return " COMMENT '" + strings.ReplaceAll(portable, "'", "''") + "'"
}

// indexExpr returns the expression that a key part indexes, and the name of the
// column when it is a bare column.
func (d mysqlDialect) indexExpr(col dbutils.IndexColumn) (expr, plain string) {
	expr = strings.TrimSpace(col.Name)
	if m := mysqlIdentRe.FindStringSubmatch(expr); m != nil {
		plain = m[1]
		expr = d.QuoteIdent(plain)
	}

	if strings.EqualFold(strings.TrimSpace(col.Collate), "NOCASE") {
		return "LOWER(" + expr + ")", ""
	}

	return expr, plain
}

// indexKey renders one key part, and returns the column name like indexExpr.
func (d mysqlDialect) indexKey(types mysqlColumnTypes, unique bool, where string, col dbutils.IndexColumn) (string, string) {
	expr, plain := d.indexExpr(col)

	// a TEXT or an expression cannot be a whole key part
	long := plain == "" || types.isText(plain)

	if unique && (long || where != "") {
		return "((" + mysqlUniqueValue(expr, where, long) + "))", plain
	}
	if plain == "" || types.isJSON(plain) {
		// a functional key part cannot be a TEXT: cast it (a prefix key, like the plain columns)
		return "((CAST(" + expr + " AS CHAR(" + strconv.Itoa(mysqlMaxPrefix) + "))))", plain
	}
	if long {
		expr += "(" + strconv.Itoa(mysqlMaxPrefix) + ")"
	}
	if col.Sort != "" {
		expr += " " + strings.ToUpper(col.Sort)
	}

	return expr, plain
}

// mysqlUniqueValue is the expression whose uniqueness stands for that of expr.
func mysqlUniqueValue(expr, where string, long bool) string {
	if long {
		expr = "SHA2(" + expr + ", 256)"
	}
	if where != "" {
		// partial unique index: NULL (never equal) when the condition is false
		expr = "CASE WHEN " + where + " THEN " + expr + " END"
	}
	return expr
}
