package core

import (
	"strings"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/tools/types"
)

// SessionFacts is what a session remembers about its sign-in besides the
// method (fork). The zero value means that nothing more is known.
type SessionFacts struct {
	// Factors are the methods of a multi-factor sign-in, in order.
	Factors []string
	// ProviderAuthTime is when the person signed in at the provider ("Continue
	// with ..."), as the provider says.
	ProviderAuthTime time.Time
}

func (f SessionFacts) addTo(params dbx.Params) {
	params["factors"] = strings.Join(f.Factors, " ")
	params["providerAuthTime"] = ""

	if !f.ProviderAuthTime.IsZero() {
		dt, _ := types.ParseDateTime(f.ProviderAuthTime.UTC())
		params["providerAuthTime"] = dt.String()
	}
}

// FindSessionFacts reads the facts of a session.
func FindSessionFacts(app App, sid string) (SessionFacts, error) {
	var row struct {
		Factors          string         `db:"factors"`
		ProviderAuthTime types.DateTime `db:"providerAuthTime"`
	}

	err := app.ConcurrentDB().NewQuery("SELECT [[factors]], [[providerAuthTime]] FROM {{" + CollectionNameSessions + "}} WHERE [[id]] = {:sid}").
		Bind(dbx.Params{"sid": sid}).One(&row)

	return SessionFacts{Factors: strings.Fields(row.Factors), ProviderAuthTime: row.ProviderAuthTime.Time()}, err
}
