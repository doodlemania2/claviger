package tests

// Fork-local addition (issue #106): a template database for the MySQL test
// apps. MySQL has no CREATE DATABASE ... TEMPLATE, and building the fixture for
// every test app takes seconds, so the template's tables are copied with
// CREATE TABLE ... LIKE (which keeps the defaults, the functional indexes and
// their comments) and INSERT ... SELECT.

import (
	"database/sql"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// mysqlTemplate is the script that copies the template database; the name of
// the new database is mysqlClonePlaceholder in it.
type mysqlTemplate struct {
	script string
}

const mysqlClonePlaceholder = "__pbt_clone__"

func openMySQLAdmin(adminURL string) (*sql.DB, error) {
	u, err := url.Parse(adminURL)
	if err != nil {
		return nil, err
	}
	pass, _ := u.User.Password()

	return sql.Open("mysql", fmt.Sprintf("%s:%s@tcp(%s)/?multiStatements=true", u.User.Username(), pass, u.Host))
}

// buildMySQLTemplate fills a template database and prepares its copy script.
func (p *testPostgres) buildMySQLTemplate() error {
	dropStaleMySQLTemplates(p.adminURL)

	// the creation time is in the name, for dropStaleMySQLTemplates
	name := randomDBName(fmt.Sprintf("pbtpl_%d_", time.Now().Unix()))
	if err := createDatabase(p.adminURL, name); err != nil {
		return err
	}
	if err := p.fill(name); err != nil {
		dropDatabase(p.adminURL, name)
		return err
	}

	db, err := openMySQLAdmin(p.adminURL)
	if err != nil {
		return err
	}
	defer db.Close()

	script, err := mysqlCopyScript(db, name)
	if err != nil {
		dropDatabase(p.adminURL, name)
		return err
	}
	p.mysql = &mysqlTemplate{script: script}

	return nil
}

// cloneMySQL creates a copy of the template database.
func (p *testPostgres) cloneMySQL() (string, error) {
	name := randomDBName("pbt_")
	if err := createDatabase(p.adminURL, name); err != nil {
		return "", err
	}
	if err := adminExec(p.adminURL, strings.ReplaceAll(p.mysql.script, mysqlClonePlaceholder, name)); err != nil {
		dropDatabase(p.adminURL, name)
		return "", fmt.Errorf("copy the mysql template: %w", err)
	}

	return name, nil
}

func mysqlCopyScript(db *sql.DB, tpl string) (string, error) {
	var out strings.Builder

	tables, err := mysqlStrings(db, `SELECT TABLE_NAME FROM information_schema.TABLES
		WHERE TABLE_SCHEMA = ? AND TABLE_TYPE = 'BASE TABLE' ORDER BY TABLE_NAME`, tpl)
	if err != nil {
		return "", err
	}
	for _, t := range tables {
		// a generated column cannot be inserted
		cols, err := mysqlStrings(db, `SELECT COLUMN_NAME FROM information_schema.COLUMNS
			WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? AND GENERATION_EXPRESSION = '' ORDER BY ORDINAL_POSITION`, tpl, t)
		if err != nil {
			return "", err
		}
		list := "`" + strings.Join(cols, "`, `") + "`"
		src, dst := "`"+tpl+"`.`"+t+"`", "`"+mysqlClonePlaceholder+"`.`"+t+"`"
		fmt.Fprintf(&out, "CREATE TABLE %s LIKE %s;\n", dst, src)

		var hasRows bool
		if err := db.QueryRow("SELECT EXISTS (SELECT 1 FROM " + src + ")").Scan(&hasRows); err != nil {
			return "", err
		}
		if hasRows {
			fmt.Fprintf(&out, "INSERT INTO %s (%s) SELECT %s FROM %s;\n", dst, list, list, src)
		}
	}

	views, err := mysqlViewsScript(db, tpl)

	return out.String() + views, err
}

// mysqlViewsScript recreates the views in an order in which a view comes after
// the ones that it reads.
func mysqlViewsScript(db *sql.DB, tpl string) (string, error) {
	views, err := mysqlStrings(db, "SELECT TABLE_NAME FROM information_schema.VIEWS WHERE TABLE_SCHEMA = ? ORDER BY TABLE_NAME", tpl)
	if err != nil {
		return "", err
	}

	defs := map[string]string{}
	for _, v := range views {
		def, err := mysqlStrings(db, "SELECT VIEW_DEFINITION FROM information_schema.VIEWS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?", tpl, v)
		if err != nil || len(def) != 1 {
			return "", fmt.Errorf("view %s: %d definitions, %w", v, len(def), err)
		}
		defs[v] = def[0]
	}

	var out strings.Builder
	for len(defs) > 0 {
		before := len(defs)
		for _, v := range views {
			def, ok := defs[v]
			if !ok || mysqlReadsAny(def, tpl, v, defs) {
				continue
			}
			fmt.Fprintf(&out, "CREATE VIEW `%s`.`%s` AS %s;\n", mysqlClonePlaceholder, v,
				strings.ReplaceAll(def, "`"+tpl+"`.", "`"+mysqlClonePlaceholder+"`."))
			delete(defs, v)
		}
		if len(defs) == before {
			return "", fmt.Errorf("the views of %s depend on each other", tpl)
		}
	}

	return out.String(), nil
}

// mysqlReadsAny reports whether the view definition reads one of the other pending views.
func mysqlReadsAny(def, tpl, self string, pending map[string]string) bool {
	for name := range pending {
		if name != self && strings.Contains(def, "`"+tpl+"`.`"+name+"`") {
			return true
		}
	}
	return false
}

func mysqlStrings(db *sql.DB, query string, args ...any) ([]string, error) {
	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}

	return out, rows.Err()
}

// dropStaleMySQLTemplates drops the templates that finished or crashed runs left.
func dropStaleMySQLTemplates(adminURL string) {
	db, err := openMySQLAdmin(adminURL)
	if err != nil {
		return
	}
	defer db.Close()

	names, err := mysqlStrings(db, `SELECT SCHEMA_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME LIKE 'pbtpl\\_%'`)
	if err != nil {
		return
	}
	for _, n := range names {
		var created int64
		if _, err := fmt.Sscanf(n, "pbtpl_%d_", &created); err == nil && time.Since(time.Unix(created, 0)) > staleTemplateAge {
			dropDatabase(adminURL, n)
		}
	}
}
