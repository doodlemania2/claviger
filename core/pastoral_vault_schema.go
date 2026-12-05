package core

// Fork-local (Claviger #86, 86-6 stage 2): the schema of the author vault.

func init() {
	// explicit pastoral_vault_* entries describe the key rows; the record log
	// must not copy them (audit_model.go keeps the list; this adds to it)
	auditExcludedCollections = append(auditExcludedCollections, CollectionNamePastoralVaultKeys)
}

// PastoralVaultKeysDataMap is the data map entry of _pastoralVaultKeys.
var PastoralVaultKeysDataMap = DataMapEntry{
	Collection: CollectionNamePastoralVaultKeys, Treatment: DataMapTreatmentErase,
	SubjectPaths:   []string{"user"},
	PersonalFields: []string{"user"},
	Note:           "Wrapped vault keys of the pastoral author vault (#86, 86-6). Only ciphertext: the vault key sealed under the recovery key and under a passkey's PRF output, which the server never sees. Export: that the person has a vault and when it was made, never the wrapped keys. Deleted when the person is erased; their vault notes then stay encrypted for good.",
}

// EnsurePastoralVaultKeys creates the _pastoralVaultKeys system collection
// when it is missing. All its rules are null: the records API shows it to
// superusers only, and every read and write goes through /api/pastoral-vault.
// It does nothing when the organizations model does not exist.
func EnsurePastoralVaultKeys(app App) error {
	orgs, err := app.FindCollectionByNameOrId(CollectionNameOrgs)
	if err != nil {
		return nil
	}

	if _, err := app.FindCollectionByNameOrId(CollectionNamePastoralVaultKeys); err == nil {
		return nil
	}

	col := NewBaseCollection(CollectionNamePastoralVaultKeys)
	col.System = true
	col.Fields.Add(
		&RelationField{Name: "org", System: true, Required: true, CollectionId: orgs.Id, MaxSelect: 1, CascadeDelete: true},
		// the person as an id, not a relation: deleting an account must never be blocked
		&TextField{Name: "user", System: true, Required: true, Max: 100},
		// salt.iv.ciphertext, base64url: the vault key sealed under the recovery key
		&TextField{Name: "recoveryWrap", System: true, Required: true, Max: 200},
		// the same vault key sealed under the WebAuthn PRF output of one passkey (optional)
		&TextField{Name: "prfWrap", System: true, Max: 200},
		&TextField{Name: "prfCredentialId", System: true, Max: vaultCredIDMax},
		&AutodateField{Name: "created", System: true, OnCreate: true},
		&AutodateField{Name: "updated", System: true, OnCreate: true, OnUpdate: true},
	)
	col.AddIndex("idx_pastoralVaultKeys_person", true, "org, user", "")

	return app.Save(col)
}

// UpgradePastoralVault adds the vault field to the pastoral notes collections
// made before it. New collections get it from the template. The field is
// harmless when the vault is off.
func UpgradePastoralVault(app App) ([]string, error) {
	cols, err := app.FindAllCollections(CollectionTypeBase)
	if err != nil {
		return nil, err
	}

	var changed []string

	for _, col := range cols {
		if !IsPastoralCollection(col) || col.Fields.GetByName("vault") != nil {
			continue
		}

		col.Fields.Add(&BoolField{Name: "vault"})

		if err := app.Save(col); err != nil {
			return changed, err
		}

		changed = append(changed, col.Name)
	}

	return changed, nil
}
