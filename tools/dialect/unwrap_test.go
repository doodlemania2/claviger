package dialect_test

import (
	"context"
	"testing"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/tools/dialect"
)

// wrapped stands in for core's context builder (App.WithContext and transaction apps):
// a builder that embeds another one.
type wrapped struct {
	dbx.Builder
	ctx context.Context
}

func TestOfLooksThroughBuilderWrappers(t *testing.T) {
	db := dbx.NewFromDB(nil, "pgx")

	cases := map[string]dbx.Builder{
		"db":            db,
		"with context":  db.WithContext(context.Background()),
		"wrapped":       &wrapped{db, context.Background()},
		"wrapped twice": &wrapped{&wrapped{db, context.Background()}, context.Background()},
	}
	for name, b := range cases {
		if got := dialect.Of(b).Name(); got != dialect.PostgresName {
			t.Errorf("%s: dialect %q, want %q", name, got, dialect.PostgresName)
		}
	}

	if dialect.IsTx(&wrapped{db, context.Background()}) {
		t.Error("IsTx: a wrapped *dbx.DB is not a transaction")
	}
	if dialect.Of(nil).Name() != dialect.SQLiteName {
		t.Error("Of(nil) should keep the historic SQLite default")
	}
}
