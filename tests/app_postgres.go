package tests

// Fork-local addition (issue #106, M4): run the regular test apps on PostgreSQL.
//
// With CLAVIGER_TEST_DB=postgres and CLAVIGER_TEST_PG_URL=postgres://... (a
// server on which the role may CREATE DATABASE), NewTestApp and
// NewTestAppWithConfig keep the default fixture (tests/data) but store the app
// data in a throwaway Postgres database instead of data.db.
//
// The SQLite fixture file cannot be used by Postgres, and a hand written copy
// of it would drift from upstream's. So the fixture is converted instead, once
// per test process:
//
//  1. the fixture is opened as a regular SQLite app (the source of truth),
//  2. its collections are imported into a fresh Postgres app (so the import path
//     builds the tables, indexes and views for the Postgres dialect), and
//  3. the rows of every table are copied over, with the values adapted to the
//     column types (SQLite is dynamically typed, 0/1 booleans become booleans...).
//
// The result is a template database. Every test app is then a
// "CREATE DATABASE ... TEMPLATE" clone of it (a file copy, a few ms), dropped
// again in Cleanup.
//
// Tests whose expectations are SQLite specific are skipped on Postgres
// through [SkipOnPostgres] (or listed in docs/datastores.md, not silently).

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/security"
)

// Environment variables that select the Postgres test mode.
const (
	// TestDBEnv selects the engine of the test apps ("postgres" or empty/"sqlite").
	TestDBEnv = "CLAVIGER_TEST_DB"
	// TestPGURLEnv is the admin connection URL of the Postgres test server.
	TestPGURLEnv = "CLAVIGER_TEST_PG_URL"
)

// IsPostgres reports whether the test apps run on PostgreSQL
// (CLAVIGER_TEST_DB=postgres).
func IsPostgres() bool {
	return strings.EqualFold(os.Getenv(TestDBEnv), "postgres")
}

// SkipOnPostgres skips the test when the test apps run on PostgreSQL.
//
// The reason is mandatory: it ends up in the CI log and the skips are
// counted (see the "postgres" job in .forgejo/workflows/test.yml).
// Use it only for documented gaps and SQLite specific expectations.
func SkipOnPostgres(t testing.TB, reason string) {
	t.Helper()

	if reason == "" {
		t.Fatal("SkipOnPostgres needs a reason")
	}

	if IsPostgres() {
		t.Skip("known_gap(postgres): " + reason)
	}
}

// ColumnType translates the SQLite column definition that an upstream test
// expects (for example "TEXT DEFAULT ” NOT NULL") to the definition of the
// engine of the test apps, so that the same assertion holds on both. The
// Postgres definitions are pinned by tools/dialect and docs/datastores.md
// ("How data is stored").
func ColumnType(sqlite string) string {
	if !IsPostgres() {
		return sqlite
	}

	switch u := os.Getenv(TestPGURLEnv); {
	case strings.HasPrefix(u, "mysql://"):
		return strings.NewReplacer(
			"TEXT DEFAULT ''", "LONGTEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT ('')",
			"JSON DEFAULT '[]'", "JSON DEFAULT ('[]')",
			`JSON DEFAULT '{"lon":0,"lat":0}'`, `JSON DEFAULT ('{"lon":0,"lat":0}')`,
			"NUMERIC DEFAULT", "DOUBLE DEFAULT",
		).Replace(sqlite)
	case isMSSQLURL(u):
		return strings.NewReplacer(
			"TEXT DEFAULT", "NVARCHAR(MAX) COLLATE Latin1_General_100_BIN2 DEFAULT",
			"JSON DEFAULT", "NVARCHAR(MAX) COLLATE Latin1_General_100_BIN2 DEFAULT",
			"NUMERIC DEFAULT", "FLOAT DEFAULT",
		).Replace(sqlite)
	}

	return strings.NewReplacer(
		"TEXT DEFAULT", `TEXT COLLATE "C" DEFAULT`,
		"JSON DEFAULT", "JSONB DEFAULT",
		"NUMERIC DEFAULT", "DOUBLE PRECISION DEFAULT",
	).Replace(sqlite)
}

// NormalizeQuotes turns the identifier quoting of the SQL that a builder of the
// test apps produced into the SQLite spelling (backticks), so that tests that
// assert a statement text hold on both engines. SQL built for the SQLite
// auxiliary database is returned as it is.
func NormalizeQuotes(sql string) string {
	if !IsPostgres() {
		return sql
	}

	if isMSSQLURL(os.Getenv(TestPGURLEnv)) {
		return mssqlBracketIdent.ReplaceAllString(sql, "`$1`")
	}

	return strings.ReplaceAll(sql, `"`, "`")
}

var mssqlBracketIdent = regexp.MustCompile(`\[([^\[\]]+)\]`)

type testPostgres struct {
	adminURL string
	tplName  string
	cloneMu  sync.Mutex

	// the template of a MySQL server (see app_clone_mysql.go)
	mysql *mysqlTemplate

	// last time the template's timestamp comment was refreshed (guarded by cloneMu)
	touched time.Time
}

// staleTemplateAge is how old a template's timestamp must be before another
// test process drops it as leaked. A live template is re-stamped on use (see
// clone), so this only has to be longer than the gap between two clones, but
// it is kept above the longest CI job as well.
const staleTemplateAge = 3 * time.Hour

var (
	testPGOnce sync.Once
	testPG     *testPostgres
	testPGErr  error
)

// pgDBs tracks the databases of the running test apps by data dir, so that a
// restarted app (NewTestApp(app.DataDir())) reuses the database of the
// original one. A database is dropped when its last app is cleaned up.
type pgDBs struct {
	mu    sync.Mutex
	byDir map[string]string // app data dir => database name
	refs  map[string]int    // database name => running apps
}

var testPGDBs = &pgDBs{byDir: map[string]string{}, refs: map[string]int{}}

func (r *pgDBs) acquire(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.refs[name]++
}

func (r *pgDBs) release(name, dir string) func() {
	return func() {
		r.mu.Lock()
		delete(r.byDir, dir)
		r.refs[name]--
		last := r.refs[name] <= 0
		if last {
			delete(r.refs, name)
		}
		r.mu.Unlock()

		if last {
			dropDatabase(testPG.adminURL, name)
		}
	}
}

// preparePostgres switches config to a fresh clone of the Postgres template
// database (or, for a restart of a running app, to its database). It returns
// a cleanup func that releases it (nil if the app stays on SQLite).
//
// srcDataDir is the data dir that the caller passed (empty for the default
// fixture) and dataDir the temp dir that the app will use.
func preparePostgres(config *core.BaseAppConfig, srcDataDir, dataDir string) (func(), error) {
	if IsLibSQL() {
		return prepareLibSQL(config, srcDataDir, dataDir) // fork: CLAVIGER_TEST_DB=libsql
	}

	if !IsPostgres() || config.DBConnect != nil {
		return nil, nil
	}

	var name string

	if srcDataDir == "" {
		testPGOnce.Do(func() {
			testPG, testPGErr = buildPostgresTemplate()
		})
		if testPGErr != nil {
			// many tests ignore the NewTestApp error and would only fail with a nil pointer panic
			panic(fmt.Sprintf("postgres test template: %v", testPGErr))
		}

		var err error
		if name, err = testPG.clone(); err != nil {
			return nil, err
		}
	} else {
		testPGDBs.mu.Lock()
		name = testPGDBs.byDir[srcDataDir]
		testPGDBs.mu.Unlock()

		if name == "" {
			return nil, nil // a custom data dir of a SQLite app
		}
	}

	testPGDBs.acquire(name)
	testPGDBs.mu.Lock()
	testPGDBs.byDir[dataDir] = name
	testPGDBs.mu.Unlock()

	config.DBConnect = connectFunc(withDatabase(testPG.adminURL, name))
	config.AuxDBConnect = core.DefaultDBConnect
	limitTestPGConns(config)

	return testPGDBs.release(name, dataDir), nil
}

// limitTestPGConns keeps the pool of a test app small: the default (120)
// times the parallel tests would exceed the max_connections of a stock server.
func limitTestPGConns(config *core.BaseAppConfig) {
	if config.DataMaxOpenConns <= 0 {
		config.DataMaxOpenConns = 6
	}
	if config.DataMaxIdleConns <= 0 {
		config.DataMaxIdleConns = 2
	}
}

func withDatabase(rawURL, name string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		panic(err)
	}
	if isMSSQLURL(rawURL) {
		// SQL Server: the database is a query parameter
		q := u.Query()
		q.Set("database", name)
		u.Path = ""
		u.RawQuery = q.Encode()
		return u.String()
	}
	u.Path = "/" + name
	return u.String()
}

func randomDBName(prefix string) string {
	return prefix + strings.ToLower(security.PseudorandomString(10))
}

func isMySQLURL(u string) bool {
	l := strings.ToLower(strings.TrimSpace(u))
	return strings.HasPrefix(l, "mysql://") || strings.HasPrefix(l, "mariadb://")
}

func isMSSQLURL(u string) bool {
	l := strings.ToLower(strings.TrimSpace(u))
	return strings.HasPrefix(l, "sqlserver://") || strings.HasPrefix(l, "mssql://")
}

// canTemplate reports whether the server clones a database with CREATE DATABASE
// ... TEMPLATE (PostgreSQL). SQL Server and CockroachDB do not: every test app then
// builds its own database from the fixture (a few seconds each, see clone). MySQL
// has its own template (app_clone_mysql.go).
func canTemplate(adminURL string) bool {
	if isMySQLURL(adminURL) || isMSSQLURL(adminURL) {
		return false
	}

	db, err := sql.Open("pgx", adminURL)
	if err != nil {
		return false
	}
	defer db.Close()

	var version string
	if err := db.QueryRow("SELECT version()").Scan(&version); err != nil {
		return false
	}

	return !strings.Contains(version, "CockroachDB")
}

// connectFunc opens the database of the engine of the test server.
func connectFunc(url string) core.DBConnectFunc {
	if isMySQLURL(url) {
		return core.MySQLDBConnect(url)
	}
	if isMSSQLURL(url) {
		return core.MSSQLDBConnect(url)
	}
	return core.PostgresDBConnect(url)
}

func adminExec(adminURL string, query string) error {
	if isMSSQLURL(adminURL) {
		db, err := sql.Open("sqlserver", adminURL)
		if err != nil {
			return err
		}
		defer db.Close()

		_, err = db.Exec(query)
		return err
	}

	if isMySQLURL(adminURL) {
		db, err := openMySQLAdmin(adminURL)
		if err != nil {
			return err
		}
		defer db.Close()

		_, err = db.Exec(query)
		return err
	}

	db, err := sql.Open("pgx", adminURL)
	if err != nil {
		return err
	}
	defer db.Close()

	_, err = db.Exec(query)
	return err
}

func createDatabase(adminURL, name string) error {
	if isMSSQLURL(adminURL) {
		return adminExec(adminURL, "CREATE DATABASE ["+name+"] COLLATE Latin1_General_100_BIN2; "+
			"ALTER DATABASE ["+name+"] SET READ_COMMITTED_SNAPSHOT ON WITH ROLLBACK IMMEDIATE")
	}
	if isMySQLURL(adminURL) {
		return adminExec(adminURL, "CREATE DATABASE `"+name+"` CHARACTER SET utf8mb4 COLLATE utf8mb4_bin")
	}
	return adminExec(adminURL, `CREATE DATABASE "`+name+`"`)
}

var (
	templateOnce sync.Once
	templateOK   bool
)

func dropDatabase(adminURL, name string) {
	if isMSSQLURL(adminURL) {
		_ = adminExec(adminURL, "IF DB_ID(N'"+name+"') IS NOT NULL BEGIN ALTER DATABASE ["+name+"] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE ["+name+"] END")
		return
	}

	if isMySQLURL(adminURL) {
		_ = adminExec(adminURL, "DROP DATABASE IF EXISTS `"+name+"`")
		return
	}

	templateOnce.Do(func() { templateOK = canTemplate(adminURL) })
	if !templateOK {
		// CockroachDB has no WITH (FORCE); CASCADE drops what is in it
		_ = adminExec(adminURL, `DROP DATABASE IF EXISTS "`+name+`" CASCADE`)
		return
	}

	_ = adminExec(adminURL, `DROP DATABASE IF EXISTS "`+name+`" WITH (FORCE)`)
}

func (p *testPostgres) clone() (string, error) {
	if p.mysql != nil {
		return p.cloneMySQL()
	}

	// no templates (SQL Server, CockroachDB): build the database from the fixture
	if p.tplName == "" {
		name := randomDBName("pbt_")
		if err := createDatabase(p.adminURL, name); err != nil {
			return "", err
		}
		if err := p.fill(name); err != nil {
			dropDatabase(p.adminURL, name)
			// many tests ignore the NewTestApp error and would only panic on a nil app
			fmt.Fprintf(os.Stderr, "TESTAPP: build the test database: %v\n", err)
			return "", fmt.Errorf("build the test database: %w", err)
		}
		return name, nil
	}

	// a template can't be accessed by two CREATE DATABASE at the same time
	p.cloneMu.Lock()
	defer p.cloneMu.Unlock()

	name := randomDBName("pbt_")

	var err error
	for range 20 {
		err = adminExec(p.adminURL, fmt.Sprintf(`CREATE DATABASE "%s" TEMPLATE "%s"`, name, p.tplName))
		if err == nil {
			p.touch()
			return name, nil
		}
		time.Sleep(100 * time.Millisecond)
	}

	return "", fmt.Errorf("clone template: %w", err)
}

// buildPostgresTemplate converts the tests/data fixture (see the file comment).
func buildPostgresTemplate() (*testPostgres, error) {
	adminURL := os.Getenv(TestPGURLEnv)
	if adminURL == "" {
		return nil, fmt.Errorf("%s is not set", TestPGURLEnv)
	}

	if isMySQLURL(adminURL) {
		p := &testPostgres{adminURL: adminURL}
		return p, p.buildMySQLTemplate()
	}

	if !canTemplate(adminURL) {
		// SQL Server, CockroachDB: nothing to prepare, every app builds its database
		return &testPostgres{adminURL: adminURL}, nil
	}

	// templates leaked by crashed runs
	dropStaleTemplates(adminURL)

	p := &testPostgres{adminURL: adminURL, tplName: randomDBName("pbtpl_")}

	if err := adminExec(adminURL, `CREATE DATABASE "`+p.tplName+`"`); err != nil {
		return nil, err
	}
	p.touch()

	if err := p.fill(p.tplName); err != nil {
		dropDatabase(adminURL, p.tplName)
		return nil, err
	}

	return p, nil
}

// touch re-stamps the template so a test process started later (packages run
// in parallel against one server) does not mistake it for a leaked one. A slow
// package once ran past the old 30-minute cutoff and lost its template mid-run.
// Call with cloneMu held, or before the template is shared.
func (p *testPostgres) touch() {
	if p.tplName == "" {
		return
	}
	if time.Since(p.touched) < time.Minute {
		return
	}
	p.touched = time.Now()
	_ = adminExec(p.adminURL, fmt.Sprintf(`COMMENT ON DATABASE "%s" IS '%d'`, p.tplName, p.touched.Unix()))
}

func dropStaleTemplates(adminURL string) {
	db, err := sql.Open("pgx", adminURL)
	if err != nil {
		return
	}
	defer db.Close()

	rows, err := db.Query(`SELECT datname FROM pg_database
		WHERE datname LIKE 'pbtpl\_%' AND shobj_description(oid, 'pg_database') ~ '^[0-9]+$'
		AND shobj_description(oid, 'pg_database')::bigint < $1`, time.Now().Add(-staleTemplateAge).Unix())
	if err != nil {
		return
	}
	var stale []string
	for rows.Next() {
		var n string
		if rows.Scan(&n) == nil {
			stale = append(stale, n)
		}
	}
	rows.Close()

	for _, n := range stale {
		dropDatabase(adminURL, n)
	}
}

func (p *testPostgres) fill(dbName string) (err error) {
	return fillFixture(connectFunc(withDatabase(p.adminURL, dbName)))
}

// fillFixture copies the tests/data fixture into the (empty) database that
// connect opens (see the file comment). Shared by the Postgres and libSQL test modes.
func fillFixture(connect core.DBConnectFunc) (err error) {
	_, currentFile, _, _ := runtime.Caller(0)
	fixtureDir := filepath.Join(path.Dir(currentFile), "data")

	// 1. the SQLite fixture
	srcDir, err := TempDirClone(fixtureDir)
	if err != nil {
		return err
	}
	defer os.RemoveAll(srcDir)

	src := core.NewBaseApp(core.BaseAppConfig{
		DataDir: srcDir,
		// no settings encryption: the template must not depend on the env of the first test
		EncryptionEnv: "",
		DBConnect:     core.DefaultDBConnect,
	})
	if err := src.Bootstrap(); err != nil {
		return fmt.Errorf("open fixture: %w", err)
	}
	defer src.ClearBootstrap()
	if err := src.RunAllMigrations(); err != nil {
		return fmt.Errorf("fixture migrations: %w", err)
	}

	// 2. an empty Postgres app (bootstrap runs the system migrations)
	dstDir, err := os.MkdirTemp("", "pb_test_pgtpl_*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dstDir)

	dstConfig := core.BaseAppConfig{
		DataDir: dstDir,
		// no settings encryption: the template must not depend on the env of the first test
		EncryptionEnv: "",
		DBConnect:     connect,
		AuxDBConnect:  core.DefaultDBConnect,
	}
	limitTestPGConns(&dstConfig)
	dst := core.NewBaseApp(dstConfig)
	if err := dst.Bootstrap(); err != nil {
		return fmt.Errorf("open postgres: %w", err)
	}
	defer dst.ClearBootstrap()

	// import the collections from the raw _collections rows: the public JSON
	// of a collection hides the secrets (token secrets, OAuth2 client secrets)
	// that the fixture's tokens and requests depend on
	data, err := rawCollections(src)
	if err != nil {
		return err
	}
	if err := dst.ImportCollections(data, false); err != nil {
		return fmt.Errorf("import collections: %w", err)
	}

	collections, err := src.FindAllCollections()
	if err != nil {
		return err
	}

	// 3. copy the rows (the raw _collections rows too: the public JSON of a
	// collection hides the token secrets that the fixture's tokens are signed with)
	return copyFixtureRows(src, dst, collections)
}

// rawCollections returns the collections as import payload, built from the
// stored rows (the "options" are flattened like in the collection JSON).
func rawCollections(app core.App) ([]map[string]any, error) {
	rows, err := app.DB().NewQuery("SELECT * FROM _collections ORDER BY rowid").Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	cols, _ := rows.Columns()
	jsonCols := map[string]bool{"fields": true, "indexes": true, "options": true}

	var result []map[string]any
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}

		m := map[string]any{}
		for i, col := range cols {
			v := vals[i]
			if b, ok := v.([]byte); ok {
				v = string(b)
			}
			if jsonCols[col] {
				var decoded any
				if err := json.Unmarshal([]byte(fmt.Sprint(v)), &decoded); err != nil {
					return nil, fmt.Errorf("collection %v %s: %w", m["name"], col, err)
				}
				v = decoded
			}
			if col == "system" {
				v = v == int64(1) || v == true
			}
			m[col] = v
		}

		if opts, ok := m["options"].(map[string]any); ok {
			for k, v := range opts {
				m[k] = v
			}
		}
		delete(m, "options")

		// SQL Server: a window function needs an ORDER BY (the fixture's one is SQLite SQL)
		if q, ok := m["viewQuery"].(string); ok && IsPostgres() && isMSSQLURL(os.Getenv(TestPGURLEnv)) {
			m["viewQuery"] = strings.NewReplacer("OVER()", "OVER (ORDER BY (SELECT NULL))", "OVER ()", "OVER (ORDER BY (SELECT NULL))").Replace(q)
		}

		result = append(result, m)
	}

	return result, rows.Err()
}

func copyFixtureRows(src, dst core.App, collections []*core.Collection) error {
	d := core.DialectOf(dst)

	tables := []string{"_collections", "_params"}
	for _, c := range collections {
		if c.IsView() {
			continue
		}
		tables = append(tables, c.Name)
	}

	return dst.RunInTransaction(func(txApp core.App) error {
		for _, table := range tables {
			dstCols, err := d.TableInfo(txApp.DB(), table)
			if err != nil {
				return fmt.Errorf("%s: %w", table, err)
			}
			colTypes := make(map[string]string, len(dstCols))
			for _, c := range dstCols {
				colTypes[c.Name] = strings.ToLower(c.Type)
			}

			rows, err := src.DB().NewQuery("SELECT * FROM {{" + table + "}} ORDER BY rowid").Rows()
			if err != nil {
				return fmt.Errorf("%s: %w", table, err)
			}

			if _, err := txApp.DB().NewQuery("DELETE FROM {{" + table + "}}").Execute(); err != nil {
				rows.Close()
				return fmt.Errorf("%s: %w", table, err)
			}

			cols, _ := rows.Columns()
			for rows.Next() {
				vals := make([]any, len(cols))
				ptrs := make([]any, len(cols))
				for i := range vals {
					ptrs[i] = &vals[i]
				}
				if err := rows.Scan(ptrs...); err != nil {
					rows.Close()
					return err
				}

				params := dbx.Params{}
				for i, col := range cols {
					typ, ok := colTypes[col]
					if !ok {
						continue // a column that the Postgres table doesn't have
					}
					params[col] = adaptFixtureValue(vals[i], typ)

					// SQL Server: the stored view queries of the fixture are SQLite SQL too
					if str, ok := params[col].(string); ok && table == "_collections" && col == "options" && isMSSQLURL(os.Getenv(TestPGURLEnv)) {
						params[col] = strings.NewReplacer("OVER()", "OVER (ORDER BY (SELECT NULL))", "OVER ()", "OVER (ORDER BY (SELECT NULL))").Replace(str)
					}
				}

				if _, err := txApp.DB().Insert(table, params).Execute(); err != nil {
					rows.Close()
					return fmt.Errorf("copy %s row: %w", table, err)
				}
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
		}

		return nil
	})
}

// adaptFixtureValue converts a SQLite value for a column of the Postgres type.
//
// It mirrors adaptSQLiteValue of cmd/migrate_db.go (the tests package cannot import
// cmd, whose tests import this one): change both together.
func adaptFixtureValue(v any, pgType string) any {
	if v == nil {
		return nil
	}

	if b, ok := v.([]byte); ok {
		v = string(b)
	}

	switch {
	case pgType == "boolean" || pgType == "tinyint(1)" || pgType == "bit":
		switch x := v.(type) {
		case int64:
			return x != 0
		case float64:
			return x != 0
		case string:
			return x == "1" || strings.EqualFold(x, "true")
		}
	case pgType == "jsonb" || pgType == "json":
		if s, ok := v.(string); ok && s == "" {
			return nil
		}
		return fmt.Sprint(v)
	case strings.Contains(pgType, "double") || pgType == "real" || pgType == "float":
		switch x := v.(type) {
		case string:
			var f float64
			if _, err := fmt.Sscan(x, &f); err == nil {
				return f
			}
		}
	case pgType == "text" || pgType == "longtext" || strings.HasPrefix(pgType, "varchar") || strings.HasPrefix(pgType, "nvarchar") || strings.HasPrefix(pgType, "character"):
		if _, ok := v.(string); !ok {
			return fmt.Sprint(v)
		}
	}

	return v
}

// CompactJSON removes the insignificant whitespace of a JSON text.
//
// A JSON value read back from Postgres (JSONB) is rendered with a space after
// the ":" and "," separators, SQLite returns the text as it was stored. Tests
// that look for a fragment of a stored JSON text compare the compact form so
// that they hold on both. Invalid JSON is returned unchanged.
func CompactJSON(s string) string {
	var buf bytes.Buffer
	if err := json.Compact(&buf, []byte(s)); err != nil {
		return s
	}
	return buf.String()
}

// PostgresURL returns the connection URL of the server database of the test app
// (Postgres or the other engine that the run is on), or an empty string if the app runs on SQLite (for tests that open the
// same database again, like the CLI commands do from the environment).
func (t *TestApp) PostgresURL() string {
	if IsLibSQL() {
		return libsqlAppURL(t.DataDir())
	}

	testPGDBs.mu.Lock()
	name := testPGDBs.byDir[t.DataDir()]
	testPGDBs.mu.Unlock()

	if name == "" {
		return ""
	}

	return withDatabase(testPG.adminURL, name)
}
