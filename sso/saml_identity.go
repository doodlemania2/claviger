package sso

import (
	"net/http"
	"strings"

	"github.com/crewjam/saml"
)

func samlIdentity(s samlSettings, a *saml.Assertion) (*Identity, error) {
	if a.Subject == nil || a.Subject.NameID == nil || strings.TrimSpace(a.Subject.NameID.Value) == "" {
		return nil, newErr(http.StatusBadGateway, "invalid_response", "The SAML response did not identify the person.").asFault(true)
	}

	nameID := strings.TrimSpace(a.Subject.NameID.Value)

	if a.Subject.NameID.Format == string(saml.TransientNameIDFormat) {
		// a transient id differs at every sign-in: no account can be linked to it
		return nil, newErr(http.StatusBadGateway, "invalid_response", "The identity provider sent a transient name id; configure a persistent or email address name id.").asFault(true)
	}

	attrs := samlAttributes(a)

	id := &Identity{
		Subject:  nameID,
		AuthTime: assertionAuthTime(a),
		Groups:   attrs[s.GroupsAttribute],

		GroupsState: samlGroupsState(s, attrs),

		Claims: map[string]any{"nameId": nameID, "issuer": a.Issuer.Value},
	}

	for k, v := range attrs {
		if len(v) == 1 {
			id.Claims[k] = v[0]
		} else {
			id.Claims[k] = v
		}
	}

	if v := attrs[s.EmailAttribute]; len(v) > 0 {
		id.Email = v[0]
	} else if strings.Contains(nameID, "@") {
		id.Email = nameID
	}

	if v := attrs[s.NameAttribute]; len(v) > 0 {
		id.Name = v[0]
	}

	// SAML has no email_verified. The address is vouched for only when the
	// connection says the identity provider is authoritative for its
	// verified domains; the domain itself is checked by ProvisionLogin.
	id.EmailVerified = s.EmailAuthoritative

	return id, nil
}

// samlAttributes collects the non-empty attribute values by name.
func samlAttributes(a *saml.Assertion) map[string][]string {
	attrs := map[string][]string{}

	for _, st := range a.AttributeStatements {
		for _, at := range st.Attributes {
			for _, v := range at.Values {
				if t := strings.TrimSpace(v.Value); t != "" {
					attrs[at.Name] = append(attrs[at.Name], t)
				}
			}
		}
	}

	return attrs
}
