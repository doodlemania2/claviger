package apis

import "github.com/doodlemania2/claviger/core"

// ClaimSMSOTPAttempt exposes claimSMSOTPAttempt to the apis_test package.
func ClaimSMSOTPAttempt(app core.App, id string) bool {
	granted, _ := claimSMSOTPAttempt(app, id)
	return granted
}
