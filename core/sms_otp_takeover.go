package core

import "github.com/doodlemania2/claviger/tools/hook"

// Fork-local (TDP-1047 U6): the credentials a pre-creator may have attached to
// an account whose number a text-message code proves for the first time.

// RemoveCredentialsForSMSTakeover deletes the linked OAuth2 identities, the
// passkeys, the API keys and the TOTP enrollment of record. Call it on a
// transaction app, in the same transaction as the save of the record itself.
func RemoveCredentialsForSMSTakeover(txApp App, record *Record) error {
	if err := txApp.DeleteAllExternalAuthsByRecord(record); err != nil {
		return err
	}

	if err := DeleteWebAuthnCredentialsByRecord(txApp, record); err != nil {
		return err
	}

	if err := DeleteAPIKeysByRecord(txApp, record); err != nil {
		return err
	}

	return DeleteTOTPByRecord(txApp, record)
}

// SMSOTPCollectionsWithoutVerifiedField names the auth collections that have
// smsOtp enabled but no verified field (stored before it became required).
// Without it the first-proof takeover never runs for them.
func SMSOTPCollectionsWithoutVerifiedField(app App) []string {
	var names []string

	collections, err := app.FindAllCollections(CollectionTypeAuth)
	if err != nil {
		return nil
	}

	for _, c := range collections {
		if c.SMSOTP.Enabled && c.SMSOTP.VerifiedField == "" {
			names = append(names, c.Name)
		}
	}

	return names
}

func (app *BaseApp) registerSMSOTPBootstrapWarning() {
	app.OnBootstrap().Bind(&hook.Handler[*BootstrapEvent]{
		Id: "__clavigerSMSOTPVerifiedFieldWarning__",
		Func: func(e *BootstrapEvent) error {
			if err := e.Next(); err != nil {
				return err
			}

			// a warning only: a stored collection keeps working
			for _, name := range SMSOTPCollectionsWithoutVerifiedField(e.App) {
				e.App.Logger().Warn("A collection signs in by text message without a verified field: "+
					"the account takeover protection of the first code sign-in is off for it. "+
					"Add a bool field and set smsOtp.verifiedField (it is required for new saves).",
					"collection", name)
			}

			return nil
		},
		Priority: 99,
	})
}
