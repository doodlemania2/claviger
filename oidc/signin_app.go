package oidc

// signInClient returns the client id behind the reference a hosted sign-in
// page works for (its data-request: an authorize request or a device
// authorization), for the claviger.signins counter. "" when there is none.
func (m *module) signInClient(ref string) string {
	if req, err := m.store.requestByID(ref); err == nil {
		return req.row.ClientId
	}

	if row, err := m.store.deviceByRef(ref); err == nil {
		return row.ClientId
	}

	return ""
}
