package dialect

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/tools/dbutils"
)

// Postgres is the PostgreSQL (16+) dialect.
var Postgres Dialect = postgresDialect{}

// Cockroach is the CockroachDB dialect (issue #106): the PostgreSQL wire
// protocol and most of its SQL, with the differences listed in cockroach.go.
var Cockroach Dialect = postgresDialect{crdb: true}

// migrationsLockKey is the pg_advisory_xact_lock key that serializes
// migration runs of concurrently starting instances ("Claviger" in ASCII).
const migrationsLockKey int64 = 0x436c617669676572

var savepointSeq atomic.Uint64

// postgresDialect is both PostgreSQL and CockroachDB (crdb): the second speaks
// the same protocol and nearly the same SQL, so it shares the code and branches
// where the engines differ (see cockroach.go for the list).
type postgresDialect struct {
	crdb bool
}

func (d postgresDialect) Name() string {
	if d.crdb {
		return CockroachName
	}
	return PostgresName
}

// A server database has no single writer limit, so reads and
// writes share one pool.
func (postgresDialect) SeparateWritePool() bool { return false }

// Same shape as the SQLite one: "r" followed by 14 hex chars.
// (gen_random_uuid is builtin since Postgres 13).
func (postgresDialect) RandomIDDefault() string {
	return `('r'||substr(replace(gen_random_uuid()::text,'-',''),1,14))`
}

// Same text format as the SQLite default: 2006-01-02 15:04:05.000Z (UTC).
func (postgresDialect) NowDefault() string {
	return `(to_char(now() at time zone 'utc','YYYY-MM-DD HH24:MI:SS.MS"Z"'))`
}

func (postgresDialect) StringDefault(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}

// Text columns use the "C" collation: strings compare and sort byte by byte,
// like SQLite's default BINARY collation, whatever the locale of the database.
// Without it the filter operators >, <, ORDER BY and the case folding of ILIKE
// would depend on the cluster's locale (and give other results than SQLite).
const textCollation = ` COLLATE "C"`

// collation is the collation clause of a text column. CockroachDB already
// sorts and compares strings byte by byte by default and rejects the locale "C".
func (d postgresDialect) collation() string {
	if d.crdb {
		return ""
	}
	return textCollation
}

func (d postgresDialect) IDColumn() string {
	return "TEXT" + d.collation() + " PRIMARY KEY DEFAULT " + d.RandomIDDefault() + " NOT NULL"
}

func (d postgresDialect) TextType() string { return "TEXT" + d.collation() }

func (d postgresDialect) TextColumn() string { return "TEXT" + d.collation() + " DEFAULT '' NOT NULL" }

// PocketBase numbers are float64 end to end. DOUBLE PRECISION keeps those
// semantics and is returned by the driver as a float64 (NUMERIC is
// returned as a string and has exact decimal arithmetic SQLite never had).
func (postgresDialect) NumberColumn() string { return "DOUBLE PRECISION DEFAULT 0 NOT NULL" }

func (postgresDialect) BoolColumn() string { return "BOOLEAN DEFAULT FALSE NOT NULL" }

func (d postgresDialect) JSONColumn(defaultValue string) string {
	return jsonColumn(d.JSONType(), defaultValue)
}

func (postgresDialect) Int64Type() string { return "BIGINT" }

func (postgresDialect) JSONType() string { return "JSONB" }

// Postgres has no rowid, so every record table gets a hidden identity
// column to keep the insertion order (list default order, @rowid sort).
func (d postgresDialect) HiddenColumns() map[string]string {
	if d.crdb {
		// CACHE 1: the default sequence cache of CockroachDB hands out ranges
		// per node, which would break the insertion order across nodes
		return map[string]string{RowIDColumn: "BIGINT GENERATED ALWAYS AS IDENTITY (CACHE 1)"}
	}
	return map[string]string{RowIDColumn: "BIGINT GENERATED ALWAYS AS IDENTITY"}
}

func (postgresDialect) RowOrder() string { return `"` + RowIDColumn + `" ASC` }

// BuildIndex renders the portable (SQLite flavored) index definition:
//   - identifiers are double quoted;
//   - "COLLATE NOCASE" becomes a lower(...) expression index (no citext extension needed);
//   - other collations are quoted;
//   - expressions are wrapped in parentheses, as Postgres requires, and their
//     backtick identifier quotes (also in the WHERE clause) become double quotes.
func (d postgresDialect) BuildIndex(idx dbutils.Index) string {
	if !idx.IsValid() {
		return ""
	}

	var str strings.Builder

	str.WriteString("CREATE ")
	if idx.Unique {
		str.WriteString("UNIQUE ")
	}
	str.WriteString("INDEX ")
	if idx.Optional {
		str.WriteString("IF NOT EXISTS ")
	}
	if idx.SchemaName != "" {
		str.WriteString(quoteIdent(idx.SchemaName))
		str.WriteString(".")
	}
	str.WriteString(quoteIdent(idx.IndexName))
	str.WriteString(" ON ")
	str.WriteString(quoteIdent(idx.TableName))
	str.WriteString(" (")

	var hasCol bool
	for _, col := range idx.Columns {
		name := strings.TrimSpace(col.Name)
		if name == "" {
			continue
		}

		if hasCol {
			str.WriteString(", ")
		}
		hasCol = true

		isExpr := strings.Contains(name, "(") || strings.Contains(name, " ")
		if isExpr {
			name = pgPortableQuotes(name)
		}

		var term string
		if isExpr {
			term = "(" + name + ")"
		} else {
			term = quoteIdent(name)
		}

		collate := strings.TrimSpace(col.Collate)

		switch {
		case strings.EqualFold(collate, "NOCASE"):
			if isExpr {
				term = "(lower(" + name + "))"
			} else {
				term = "lower(" + term + ")"
			}
		case strings.EqualFold(collate, "BINARY"):
			term += d.collation()
		case collate != "":
			term += " COLLATE " + quoteIdent(collate)
		}

		str.WriteString(term)

		if col.Sort != "" {
			str.WriteString(" ")
			str.WriteString(strings.ToUpper(col.Sort))
		}
	}

	str.WriteString(")")

	if idx.Where != "" {
		str.WriteString(" WHERE ")
		str.WriteString(pgPortableQuotes(idx.Where))
	}

	return str.String()
}

// pgPortableQuotes converts the backtick identifier quotes of the portable
// index form (the one stored in the collection "indexes" field) in an
// expression or WHERE clause to Postgres double quotes.
func pgPortableQuotes(expr string) string {
	return strings.ReplaceAll(expr, "`", `"`)
}

// ConvertMultiplicity changes the column type in place with
// "ALTER COLUMN ... TYPE ... USING". Postgres refuses to retype a
// column that is used by a view so the views are dropped and recreated.
func (d postgresDialect) ConvertMultiplicity(db dbx.Builder, table, column string, toMultiple bool) (bool, error) {
	if d.crdb {
		return cockroachConvertMultiplicity(db, table, column, toMultiple)
	}

	// a field that is added together with its data has the target type already
	// (the caller cannot tell it from a real single <-> multiple change)
	var dataType string
	_ = db.NewQuery(`SELECT data_type::text FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = {:table} AND column_name = {:column}`).
		Bind(dbx.Params{"table": table, "column": column}).Row(&dataType)
	if dataType == "" || (toMultiple && dataType == "jsonb") || (!toMultiple && dataType == "text") {
		return true, nil
	}

	views, err := pgListViews(db)
	if err != nil {
		return true, err
	}

	for i := len(views) - 1; i >= 0; i-- {
		if _, err := db.NewQuery("DROP VIEW " + quoteIdent(views[i].Name)).Execute(); err != nil {
			return true, err
		}
	}

	t, c := quoteIdent(table), quoteIdent(column)

	var alter string
	if toMultiple {
		// single (text) -> multiple (array)
		alter = fmt.Sprintf(
			`ALTER TABLE %[1]s
				ALTER COLUMN %[2]s DROP DEFAULT,
				ALTER COLUMN %[2]s TYPE JSONB USING (
					CASE WHEN COALESCE(%[2]s, '') = '' THEN '[]'::jsonb ELSE jsonb_build_array(%[2]s) END
				),
				ALTER COLUMN %[2]s SET DEFAULT '[]'::jsonb`,
			t, c,
		)
	} else {
		// multiple (array) -> single (keep only the last element)
		alter = fmt.Sprintf(
			`ALTER TABLE %[1]s
				ALTER COLUMN %[2]s DROP DEFAULT,
				ALTER COLUMN %[2]s TYPE TEXT COLLATE "C" USING (
					CASE
						WHEN %[2]s IS NULL THEN ''
						WHEN jsonb_typeof(%[2]s) = 'array' THEN COALESCE(%[2]s ->> -1, '')
						WHEN jsonb_typeof(%[2]s) = 'string' THEN %[2]s #>> '{}'
						ELSE %[2]s::text
					END
				),
				ALTER COLUMN %[2]s SET DEFAULT ''`,
			t, c,
		)
	}

	if _, err := db.NewQuery(alter).Execute(); err != nil {
		return true, err
	}

	for _, v := range views {
		if _, err := db.NewQuery(v.CreateSQL).Execute(); err != nil {
			return true, err
		}
	}

	return true, nil
}

func pgListViews(db dbx.Builder) ([]ViewDef, error) {
	rows := []struct {
		Name string `db:"name"`
		Def  string `db:"def"`
	}{}

	// ordered by oid to keep the creation (and therefore dependency) order
	err := db.NewQuery(`
		SELECT c.relname::text AS name, pg_get_viewdef(c.oid, true) AS def
		FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE c.relkind = 'v' AND n.nspname = current_schema()
		ORDER BY c.oid
	`).All(&rows)
	if err != nil {
		return nil, err
	}

	result := make([]ViewDef, 0, len(rows))
	for _, r := range rows {
		result = append(result, ViewDef{
			Name:      r.Name,
			CreateSQL: "CREATE VIEW " + quoteIdent(r.Name) + " AS " + strings.TrimRight(strings.TrimSpace(r.Def), "; \n"),
		})
	}

	return result, nil
}

func (postgresDialect) HasTable(db dbx.Builder, name string) bool {
	var exists int

	err := db.NewQuery(`
		SELECT 1 FROM information_schema.tables
		WHERE table_schema = current_schema() AND LOWER(table_name) = LOWER({:name})
		LIMIT 1
	`).Bind(dbx.Params{"name": name}).Row(&exists)

	return err == nil && exists > 0
}

// pgColumnsQuery lists the visible columns of a table or view
// (the hidden row id column is excluded).
const pgColumnsQuery = `
	SELECT
		(a.attnum - 1)::int AS cid,
		a.attname::text AS name,
		format_type(a.atttypid, a.atttypmod) AS type,
		a.attnotnull AS notnull,
		pg_get_expr(d.adbin, d.adrelid) AS dflt_value,
		(CASE WHEN EXISTS (
			SELECT 1 FROM pg_index i
			WHERE i.indrelid = a.attrelid AND i.indisprimary AND a.attnum = ANY (i.indkey)
		) THEN 1 ELSE 0 END)::int AS pk
	FROM pg_class c
	JOIN pg_namespace n ON n.oid = c.relnamespace
	JOIN pg_attribute a ON a.attrelid = c.oid
	LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
	WHERE n.nspname = current_schema()
		AND c.relname = {:name}
		AND c.relkind IN ('r', 'v', 'p', 'm')
		AND a.attnum > 0
		AND NOT a.attisdropped
		AND a.attname <> '` + RowIDColumn + `'
	ORDER BY a.attnum
`

func (postgresDialect) TableColumns(db dbx.Builder, table string) ([]string, error) {
	info, err := pgTableInfo(db, table)
	if err != nil {
		return nil, err
	}

	columns := make([]string, 0, len(info))
	for _, row := range info {
		columns = append(columns, row.Name)
	}

	return columns, nil
}

func (postgresDialect) TableInfo(db dbx.Builder, table string) ([]*TableInfoRow, error) {
	info, err := pgTableInfo(db, table)
	if err != nil {
		return nil, err
	}

	if len(info) == 0 {
		return nil, fmt.Errorf("empty table info probably due to invalid or missing table %s", table)
	}

	return info, nil
}

func pgTableInfo(db dbx.Builder, table string) ([]*TableInfoRow, error) {
	info := []*TableInfoRow{}

	err := db.NewQuery(pgColumnsQuery).Bind(dbx.Params{"name": table}).All(&info)

	return info, err
}

func (d postgresDialect) TableIndexes(db dbx.Builder, table string) (map[string]string, error) {
	// CockroachDB records every unique index in pg_constraint, so only the
	// primary key is excluded there
	constraintFilter := "TRUE"
	if d.crdb {
		constraintFilter = "(c.contype = 'p' OR i.indexname LIKE i.tablename || '\\_%\\_key')"
	}

	rows := []struct {
		Name   string `db:"name"`
		SQL    string `db:"sql"`
		Schema string `db:"schema"`
	}{}

	// constraint indexes (primary key, unique constraints) are
	// excluded, like SQLite excludes its "sqlite_autoindex_*" ones
	err := db.NewQuery(`
		SELECT i.indexname::text AS name, i.indexdef AS sql, i.schemaname::text AS schema
		FROM pg_indexes i
		WHERE i.schemaname = current_schema()
			AND i.tablename = {:table}
			AND NOT EXISTS (
				SELECT 1 FROM pg_constraint c
				JOIN pg_class ic ON ic.oid = c.conindid
				WHERE ic.relname = i.indexname AND c.connamespace = (SELECT oid FROM pg_namespace WHERE nspname = i.schemaname)
					AND ` + constraintFilter + `
			)
	`).Bind(dbx.Params{"table": table}).All(&rows)
	if err != nil {
		return nil, err
	}

	result := make(map[string]string, len(rows))
	for _, r := range rows {
		result[r.Name] = PortableIndex(r.SQL, r.Schema, table)
	}

	return result, nil
}

var (
	pgIndexQualifiedTable = regexp.MustCompile(`(?i)\sON\s+(?:"?[A-Za-z0-9_]+"?\.)+`)
	pgIndexUsing          = regexp.MustCompile(`(?i)\s+USING\s+\w+\s*\(`)
	pgIndexLowerCol       = regexp.MustCompile(`(?i)^lower\(\s*("?)([^()"\s]+)("?)\s*\)$`)
	pgIndexCollateC       = regexp.MustCompile(`(?i)\s+COLLATE\s+"C"`)
	pgIndexCollateQ       = regexp.MustCompile(`(?i)\s+COLLATE\s+"([^"]+)"`)
	pgIndexTypeCasts      = regexp.MustCompile(`(?i)::(?:text|string|character varying|double precision|float8|float|boolean|bool|bigint|int8|jsonb)\b`)
)

// PortableIndex converts a pg_get_indexdef() definition back to PocketBase's
// portable (SQLite flavoured, backtick quoted) CREATE INDEX form, the one that
// the collection "indexes" field stores and exports, so that the indexes of
// the live database can be compared with the collection ones on both engines.
//
// It is the inverse of [Dialect.BuildIndex] for the indexes that Claviger
// creates: a lower(column) expression becomes "column COLLATE NOCASE" and the
// default "C" collation of the text columns is implied. Anything it does not
// recognize stays as written.
func PortableIndex(def, schema, table string) string {
	def = strings.Replace(def, " ON "+schema+".", " ON ", 1)
	def = pgIndexQualifiedTable.ReplaceAllString(def, " ON ") // CockroachDB: database.schema.table
	def = pgIndexUsing.ReplaceAllString(def, " (")

	// split the definition in "head (columns) [WHERE ...]" with the same
	// parser that the collections use (ParseIndex)
	def = pgIndexCollateC.ReplaceAllString(def, "")
	def = pgIndexCollateQ.ReplaceAllString(def, " COLLATE $1")

	idx := dbutils.ParseIndex(def)
	if !idx.IsValid() {
		return def // not a plain index definition, keep the Postgres text
	}

	idx.SchemaName = ""
	idx.TableName = table

	// CockroachDB spells the default sort order out
	for i := range idx.Columns {
		if strings.EqualFold(idx.Columns[i].Sort, "ASC") {
			idx.Columns[i].Sort = ""
		}
	}

	for i, col := range idx.Columns {
		name := strings.TrimSpace(col.Name)

		if m := pgIndexLowerCol.FindStringSubmatch(name); m != nil && col.Collate == "" {
			idx.Columns[i].Name = m[2]
			idx.Columns[i].Collate = "NOCASE"
			continue
		}

		idx.Columns[i].Name = pgIndexTypeCasts.ReplaceAllString(name, "")
	}

	// pg_get_indexdef wraps the predicate in parentheses
	where := strings.TrimSpace(idx.Where)
	if len(where) > 1 && where[0] == '(' && where[len(where)-1] == ')' && balancedParens(where[1:len(where)-1]) {
		where = strings.TrimSpace(where[1 : len(where)-1])
	}
	where = pgIndexTypeCasts.ReplaceAllString(where, "")
	where = strings.ReplaceAll(where, " <> ", " != ")
	idx.Where = where

	return idx.Build()
}

func balancedParens(s string) bool {
	depth := 0
	for _, r := range s {
		switch r {
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				return false
			}
		}
	}
	return depth == 0
}

func (postgresDialect) IndexOwner(db dbx.Builder, indexName string, skipTables ...string) string {
	q := db.Select("tablename").
		From("pg_indexes").
		AndWhere(dbx.NewExp("schemaname = current_schema()"))

	for i, t := range skipTables {
		q.AndWhere(dbx.NewExp(
			fmt.Sprintf("LOWER([[tablename]]) != LOWER({:skip%d})", i),
			dbx.Params{fmt.Sprintf("skip%d", i): t},
		))
	}

	var owner string
	_ = q.AndWhere(dbx.NewExp("LOWER([[indexname]]) = LOWER({:indexName})", dbx.Params{"indexName": indexName})).
		Limit(1).
		Row(&owner)

	return owner
}

func (d postgresDialect) Vacuum(db dbx.Builder) error {
	if d.crdb {
		return nil // garbage collection is automatic
	}
	_, err := db.NewQuery("VACUUM").Execute()
	return err
}

// autovacuum/analyze take care of it
func (postgresDialect) Optimize(db dbx.Builder) error { return nil }

// there is no wal file to truncate
func (postgresDialect) Checkpoint(db dbx.Builder) error { return nil }

func (d postgresDialect) LockMigrations(db dbx.Builder) error {
	if d.crdb {
		return cockroachLockMigrations(db)
	}
	_, err := db.NewQuery("SELECT pg_advisory_xact_lock(" + strconv.FormatInt(migrationsLockKey, 10) + ")").Execute()
	return err
}

// Try wraps fn in a savepoint when db is a transaction because a failed
// statement aborts the whole Postgres transaction ("current transaction
// is aborted, commands ignored until end of transaction block").
func (d postgresDialect) Try(db dbx.Builder, fn func() error) error {
	// CockroachDB cannot roll back to a savepoint after DDL: a failure aborts the transaction
	if !IsTx(db) || d.crdb {
		return fn()
	}

	name := "claviger_try_" + strconv.FormatUint(savepointSeq.Add(1), 10)

	if _, err := db.NewQuery("SAVEPOINT " + name).Execute(); err != nil {
		return err
	}

	if err := fn(); err != nil {
		if _, rbErr := db.NewQuery("ROLLBACK TO SAVEPOINT " + name).Execute(); rbErr != nil {
			return fmt.Errorf("%w (and savepoint rollback failed: %v)", err, rbErr)
		}
		_, _ = db.NewQuery("RELEASE SAVEPOINT " + name).Execute()
		return err
	}

	_, err := db.NewQuery("RELEASE SAVEPOINT " + name).Execute()

	return err
}

func (postgresDialect) QuoteIdent(name string) string { return quoteIdent(name) }

// quoteIdent double quotes a Postgres identifier.
func quoteIdent(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

func (postgresDialect) DropSuffix() string { return " CASCADE" }

// DetachDependentViews drops the views that select (transitively) from the
// named view, in reverse dependency order, and returns the func that recreates
// them in dependency order.
func (postgresDialect) DetachDependentViews(db dbx.Builder, view string) (func() error, error) {
	noop := func() error { return nil }

	var dependents []string
	err := db.NewQuery(`
		WITH RECURSIVE deps(oid) AS (
			SELECT c.oid FROM pg_class c
			JOIN pg_namespace n ON n.oid = c.relnamespace
			WHERE n.nspname = current_schema() AND c.relname = {:view}
			UNION
			SELECT r.ev_class FROM deps d
			JOIN pg_depend dep ON dep.refobjid = d.oid AND dep.deptype = 'n'
			JOIN pg_rewrite r ON r.oid = dep.objid
			WHERE r.ev_class <> d.oid
		)
		SELECT c.relname::text FROM deps d
		JOIN pg_class c ON c.oid = d.oid
		WHERE c.relkind = 'v' AND c.relname <> {:view}
	`).Bind(dbx.Params{"view": view}).Column(&dependents)
	if err != nil {
		return noop, err
	}
	if len(dependents) == 0 {
		return noop, nil
	}

	all, err := pgListViews(db)
	if err != nil {
		return noop, err
	}

	isDependent := make(map[string]bool, len(dependents))
	for _, name := range dependents {
		isDependent[name] = true
	}

	var detached []ViewDef // dependency (creation) order
	for _, v := range all {
		if isDependent[v.Name] {
			detached = append(detached, v)
		}
	}

	for i := len(detached) - 1; i >= 0; i-- {
		if _, err := db.NewQuery("DROP VIEW " + quoteIdent(detached[i].Name)).Execute(); err != nil {
			return noop, err
		}
	}

	return func() error {
		for _, v := range detached {
			if _, err := db.NewQuery(v.CreateSQL).Execute(); err != nil {
				return fmt.Errorf("failed to recreate the dependent view %s: %w", v.Name, err)
			}
		}
		return nil
	}, nil
}

// Retries: PostgreSQL aborts a transaction on a deadlock (40P01) or a
// serialization failure (40001) and expects the client to run it again, as
// CockroachDB does for 40001 (#177).
func (d postgresDialect) Retries() bool { return true }

// SQLState returns the SQLSTATE code of a driver error (pgx), or "" when err
// carries none. The check goes through the SQLState method of the driver
// error, so this package needs no driver. The code names the failure class and
// never carries row data, so it is safe to log.
func SQLState(err error) string {
	var se interface{ SQLState() string }
	if err != nil && errors.As(err, &se) {
		return se.SQLState()
	}
	return ""
}

// IsRetryable is SQLSTATE 40001 (serialization_failure, raised by
// CockroachDB for conflicting transactions and for "restart transaction", and
// by PostgreSQL under REPEATABLE READ/SERIALIZABLE) or, on PostgreSQL,
// 40P01 (deadlock_detected).
func (d postgresDialect) IsRetryable(err error) bool {
	switch SQLState(err) {
	case "40001":
		return true
	case "40P01":
		return !d.crdb
	}
	return false
}

func (postgresDialect) AdaptDDL(sql string) string { return sql }

var (
	pendingDropsMu sync.Mutex
	pendingDrops   = map[dbx.Builder][]string{}
)

func (d postgresDialect) FinishIndexDrops(db dbx.Builder) error {
	if !d.crdb {
		return nil
	}

	pendingDropsMu.Lock()
	names := pendingDrops[db]
	delete(pendingDrops, db)
	pendingDropsMu.Unlock()

	for _, name := range names {
		var table string
		if err := db.NewQuery(`SELECT tablename FROM pg_indexes WHERE schemaname = current_schema() AND indexname = {:name}`).
			Bind(dbx.Params{"name": name}).Row(&table); err != nil || table == "" {
			continue
		}
		if _, err := db.NewQuery("DROP INDEX " + quoteIdent(table) + "@" + quoteIdent(name)).Execute(); err != nil {
			return err
		}
	}

	return nil
}

func (d postgresDialect) DropIndexIfExists(db dbx.Builder, table, name string) error {
	if d.crdb {
		// CockroachDB refuses to create an index under the name of one that was
		// dropped in the same transaction ("being dropped, try again later"):
		// rename it out of the way first
		var exists int
		if err := db.NewQuery(`SELECT 1 FROM pg_indexes WHERE schemaname = current_schema() AND tablename = {:table} AND indexname = {:name}`).
			Bind(dbx.Params{"table": table, "name": name}).Row(&exists); err != nil || exists != 1 {
			return nil
		}
		tmp := "claviger_drop_" + strconv.FormatUint(savepointSeq.Add(1), 10) + "_" + strconv.FormatInt(time.Now().UnixNano(), 36)
		if _, err := db.NewQuery("ALTER INDEX " + quoteIdent(table) + "@" + quoteIdent(name) + " RENAME TO " + quoteIdent(tmp)).Execute(); err != nil {
			return err
		}
		pendingDropsMu.Lock()
		pendingDrops[db] = append(pendingDrops[db], tmp)
		pendingDropsMu.Unlock()
		return nil
	}

	_, err := db.NewQuery("DROP INDEX IF EXISTS [[" + name + "]]").Execute()
	return err
}

func (postgresDialect) TextCastType() string { return "TEXT" }
