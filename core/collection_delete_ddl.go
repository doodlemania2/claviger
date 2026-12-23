package core

import (
	"fmt"
	"slices"
	"strings"

	"github.com/doodlemania2/claviger/tools/dialect"
)

// Fork-local addition (issue #106).

// ddlCommits reports whether a DDL statement commits the transaction (MySQL).
func ddlCommits(app App) bool {
	_, ok := dialectOf(app).(dialect.DDLCommitter)
	return ok
}

// deleteCollectionDDLLast is the body of the collection delete transaction on an
// engine where the DROP commits it: everything that can refuse the delete (the
// views that read the collection, the hooks) runs before the drop, otherwise a
// refused delete would have lost the table with its records.
//
// It does not make the delete atomic: a failed DROP can leave the row deleted, and
// an error after the drop (a hook after its e.Next(), a later step of an import
// with deleteMissing) does not bring the table back.
func deleteCollectionDDLLast(e *CollectionEvent, engine dialect.DDLCommitter) error {
	if !e.Collection.disableIntegrityChecks {
		if err := refuseReadCollection(e.App, e.Collection, engine); err != nil {
			return err
		}
	}

	if err := e.Next(); err != nil {
		return err
	}

	if e.Collection.IsView() {
		return e.App.DeleteView(e.Collection.Name)
	}

	return e.App.DeleteTable(e.Collection.Name)
}

// refuseReadCollection fails when a view collection selects from the collection.
func refuseReadCollection(app App, collection *Collection, engine dialect.DDLCommitter) error {
	readers, err := engine.ViewsReading(app.DB(), collection.Name)
	if err != nil {
		return fmt.Errorf("[%s] failed to check the view dependencies: %w", collection.Name, err)
	}
	if len(readers) == 0 {
		return nil
	}

	views, err := app.FindAllCollections(CollectionTypeView)
	if err != nil {
		return fmt.Errorf("[%s] failed to check the view dependencies: %w", collection.Name, err)
	}

	var names []string
	for _, v := range views {
		if v.Id != collection.Id && slices.Contains(readers, v.Name) {
			names = append(names, v.Name)
		}
	}
	if len(names) > 0 {
		return fmt.Errorf("[%s] failed to delete due to existing view dependency: %s", collection.Name, strings.Join(names, ", "))
	}

	return nil
}
