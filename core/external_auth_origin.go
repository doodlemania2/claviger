package core

// Fork-local: how a sign-in provider came to an account
// (docs/specs/erasure-provider-proof.md, "What a proof is worth").

const (
	// ExternalAuthOriginField is the hidden field of _externalAuths.
	ExternalAuthOriginField = "origin"

	// ExternalAuthOriginSignUp: the provider sign-in created the account.
	ExternalAuthOriginSignUp = "signup"

	// ExternalAuthOriginExisting: the oldest link of its account when the field
	// was added.
	ExternalAuthOriginExisting = "existing"
)

// Origin returns how the link came to the account, or "" when it was connected
// later.
func (m *ExternalAuth) Origin() string {
	return m.GetString(ExternalAuthOriginField)
}

// SetExternalAuthOrigin says where a link that is about to be saved comes from.
// created is true in the one place where a provider sign-in has just created
// the account. replaced is the link this sign-in was found by: when an
// unverified account is linked anew to the same identity, the new link keeps
// the age and the origin of the old one.
func SetExternalAuthOrigin(link, replaced *ExternalAuth, created bool) {
	switch {
	case created:
		link.SetRaw(ExternalAuthOriginField, ExternalAuthOriginSignUp)
	case replaced != nil && replaced.RecordRef() == link.RecordRef() && replaced.CollectionRef() == link.CollectionRef() &&
		replaced.Provider() == link.Provider() && replaced.ProviderId() == link.ProviderId():
		link.SetRaw(ExternalAuthOriginField, replaced.Origin())
		link.SetRaw("created", replaced.Created())
	}
}

// registerExternalAuthOriginHooks keeps the origin out of reach of the records
// API, also of a superuser.
func (app *BaseApp) registerExternalAuthOriginHooks() {
	app.OnRecordCreateRequest(CollectionNameExternalAuths).BindFunc(func(e *RecordRequestEvent) error {
		e.Record.Set(ExternalAuthOriginField, "")

		return e.Next()
	})

	app.OnRecordUpdateRequest(CollectionNameExternalAuths).BindFunc(func(e *RecordRequestEvent) error {
		e.Record.Set(ExternalAuthOriginField, e.Record.Original().GetString(ExternalAuthOriginField))

		return e.Next()
	})
}
