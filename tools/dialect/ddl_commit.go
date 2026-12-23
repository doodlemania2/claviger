package dialect

import "ganigeorgiev.com/pocketbase/dbx"

// DDLCommitter is implemented by the dialects of the engines (MySQL) on which
// a DDL statement commits the open transaction: what ran before it can no
// longer be rolled back, so it has to come after everything that can fail.
type DDLCommitter interface {
	// ViewsReading returns the names of the views that select from the table or view.
	ViewsReading(db dbx.Builder, name string) ([]string, error)
}

var _ DDLCommitter = mysqlDialect{}

// ViewsReading implements [DDLCommitter].
func (mysqlDialect) ViewsReading(db dbx.Builder, name string) ([]string, error) {
	var views []string

	err := db.NewQuery(`SELECT DISTINCT VIEW_NAME FROM information_schema.VIEW_TABLE_USAGE
		WHERE VIEW_SCHEMA = DATABASE() AND TABLE_SCHEMA = DATABASE() AND TABLE_NAME = {:name}
		ORDER BY VIEW_NAME`).Bind(dbx.Params{"name": name}).Column(&views)

	return views, err
}
