package apis

import (
	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/core"
)

// claimSMSOTPAttempt takes one of the smsOTPMaxAttempts guesses a code allows
// and reports whether it got one. It is a single conditional UPDATE, so any
// number of concurrent guesses together evaluate at most smsOTPMaxAttempts
// codes; a read of the count followed by a write of count+1 would let every
// guess of a burst see the same count.
func claimSMSOTPAttempt(app core.App, id string) bool {
	res, err := app.NonconcurrentDB().NewQuery(
		"UPDATE {{" + core.CollectionNameSMSOTPs + "}} SET [[attempts]] = [[attempts]] + 1 " +
			"WHERE [[id]] = {:id} AND [[attempts]] < {:max}",
	).Bind(dbx.Params{"id": id, "max": smsOTPMaxAttempts}).Execute()
	if err != nil {
		return false
	}

	n, err := res.RowsAffected()

	return err == nil && n == 1
}
