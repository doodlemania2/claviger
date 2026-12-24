package core

// Fork-local addition — not upstream PocketBase (issue #106).

import (
	"regexp"
	"slices"
	"strings"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/tools/dialect"
	"github.com/doodlemania2/claviger/tools/inflector"
	"github.com/doodlemania2/claviger/tools/search"
)

var _ search.DialectProvider = (*RecordFieldResolver)(nil)

// Dialect implements [search.DialectProvider]: the filters are built for the
// database that the resolver's app stores its data in.
func (r *RecordFieldResolver) Dialect() dialect.Dialect {
	return dialectOf(r.app)
}

// leftJoin attaches a resolver join to the query. A join without a
// condition (a cross join, or a lateral set returning function) needs an
// explicit "ON TRUE" on Postgres.
func (r *RecordFieldResolver) leftJoin(query *dbx.SelectQuery, join *search.Join) {
	if apply := search.LateralJoin(r.Dialect()); join.On == nil && apply != "" {
		query.Join(apply, join.TableName+" "+join.TableAlias, nil)
		return
	}

	on := join.On
	if on == nil {
		if cond := r.Dialect().JoinOn(); cond != "" {
			on = dbx.NewExp(cond)
		}
	}

	query.LeftJoin(join.TableName+" "+join.TableAlias, on)
}

var (
	orderTermRegex   = regexp.MustCompile(`(?is)^(.*?)\s+(ASC|DESC)(?:\s+NULLS\s+(FIRST|LAST))?\s*$`)
	plainColumnRegex = regexp.MustCompile(`^\s*\[\[[^\[\]]+\]\]\s*$`)
	aliasRefRegex    = regexp.MustCompile(`\[\[([^\[\]\.]+)\.`) // upstream v0.43.0 join aliases contain "-"
)

// refersToJoin reports whether expr uses a column of another table than base.
func refersToJoin(expr, base string) bool {
	return slices.ContainsFunc(aliasRefRegex.FindAllStringSubmatch(expr, -1), func(ref []string) bool {
		return ref[1] != base
	})
}

// groupJoinedOrderBy lets a query that is deduplicated and sorted by a column
// of a joined table run on engines that don't allow it with SELECT DISTINCT
// (Postgres: "ORDER BY expressions must appear in select list").
//
// It replaces the DISTINCT with a GROUP BY the primary key of the base table
// (every other selected column is functionally dependent on it) and sorts the
// groups by the first value of the joined column in the requested order,
// which is a deterministic pick among the related rows.
func (r *RecordFieldResolver) groupJoinedOrderBy(query *dbx.SelectQuery) {
	mssql := r.Dialect().Name() == dialect.MSSQLName
	if (!r.Dialect().StrictTypes() && !mssql) || r.baseCollection == nil || r.baseCollection.IsView() {
		return
	}

	info := query.Info()
	if len(info.OrderBy) == 0 || len(info.From) == 0 {
		return
	}

	base := r.baseCollectionAlias
	if base == "" {
		base = inflector.Columnify(r.baseCollection.Name)
	}

	var rewritten bool

	terms := make([]string, len(info.OrderBy))
	for i, term := range info.OrderBy {
		terms[i] = term

		// not part of the select list either, but fine with a GROUP BY
		if strings.EqualFold(strings.TrimSpace(term), "RANDOM()") || (mssql && strings.EqualFold(strings.TrimSpace(term), "NEWID()")) {
			rewritten = true
			continue
		}

		m := orderTermRegex.FindStringSubmatch(term)
		if m == nil {
			continue
		}

		if !refersToJoin(m[1], base) {
			// an expression over the base table is not in the select list
			// either, but depends on the primary key that is grouped by
			rewritten = rewritten || !plainColumnRegex.MatchString(m[1])
			continue
		}

		dir := strings.ToUpper(m[2])
		nulls := "NULLS FIRST"
		if dir == "DESC" {
			nulls = "NULLS LAST"
		}
		if m[3] != "" {
			nulls = "NULLS " + strings.ToUpper(m[3])
		}

		if mssql {
			// the smallest (ASC) or largest (DESC) value of the related rows
			agg := "MIN"
			if dir == "DESC" {
				agg = "MAX"
			}
			terms[i] = agg + "(" + m[1] + ") " + dir
		} else {
			terms[i] = "(ARRAY_AGG(" + m[1] + " ORDER BY " + m[1] + " " + dir + " " + nulls + "))[1] " + dir + " " + nulls
		}
		rewritten = true
	}

	if !rewritten {
		return
	}

	query.Distinct(false)
	if mssql {
		// SQL Server has no functional dependence: group by every column that "SELECT base.*" selects
		cols := dialect.MSSQLAllColumns(r.app.DB(), r.baseCollection.Name)
		groups := make([]string, 0, len(cols))
		for _, col := range cols {
			groups = append(groups, "[["+base+"."+col+"]]")
		}
		if len(groups) == 0 {
			groups = append(groups, "[["+base+".id]]")
		}
		query.GroupBy(groups...)
	} else {
		query.GroupBy("[[" + base + ".id]]")
	}
	query.OrderBy(terms...)
}

var _ search.DefaultOrderProvider = (*RecordFieldResolver)(nil)

// DefaultOrder implements [search.DefaultOrderProvider]: insertion order,
// on the engines where it is not implicit and for collections that have it
// (views don't). It is empty on SQLite, which keeps its queries unchanged.
func (r *RecordFieldResolver) DefaultOrder() string {
	d := r.Dialect()

	if _, ok := d.HiddenColumns()[dialect.RowIDColumn]; !ok || r.baseCollection == nil || r.baseCollection.IsView() {
		return ""
	}

	base := r.baseCollectionAlias
	if base == "" {
		base = inflector.Columnify(r.baseCollection.Name)
	}

	return "[[" + base + "." + dialect.RowIDColumn + "]] ASC"
}
