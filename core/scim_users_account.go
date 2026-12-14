package core

import "context"

// scimCreateAccount creates the verified account SCIM provisions for an email
// that has no account yet (inside the SCIMCreateUser transaction).
func scimCreateAccount(txApp App, ctx context.Context, col *Collection, email string, a SCIMUserAttrs) (*Record, error) {
	user := NewRecord(col)
	user.SetEmail(email)
	user.SetRandomPassword()
	user.SetVerified(true)

	if scimNameField(col) {
		if n := a.name(); n != "" {
			user.Set("name", n)
		}
	}

	if err := txApp.WithContext(ctx).Save(user); err != nil {
		if existsAfterConflict(txApp, col, email) {
			return nil, scimErr(409, "uniqueness", "An account with that email already exists.")
		}

		return nil, scimErr(400, "invalidValue", err.Error())
	}

	return user, nil
}
