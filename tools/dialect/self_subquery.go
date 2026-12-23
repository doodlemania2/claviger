package dialect

// SelfSubquery renders the subquery of an UPDATE or DELETE that selects from
// the table that the statement changes. query is a SELECT of the single column
// column, without the parentheses.
//
// MySQL refuses it (error 1093) unless the rows are materialized first, which
// the DISTINCT of the derived table forces. The other engines get "(query)".
func SelfSubquery(d Dialect, column, query string) string {
	if d.Name() != MySQLName {
		return "(" + query + ")"
	}

	col := d.QuoteIdent(column)

	return "(SELECT " + col + " FROM (SELECT DISTINCT " + col + " FROM (" + query + ") AS `_self0`) AS `_self`)"
}
