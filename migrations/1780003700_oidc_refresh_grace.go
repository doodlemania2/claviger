package migrations

import (
	"github.com/doodlemania2/claviger/core"
)

// Fork-local: the refresh token reuse grace (oidc.RefreshReuseGrace). A
// rotated refresh token records when it was used, and each token records the
// one it was rotated from, so a client whose refresh response was lost can
// present the old token again within the grace and get a new pair, while the
// pair it never received is revoked.
func init() {
	core.SystemMigrations.Register(func(txApp core.App) error {
		col, err := txApp.FindCollectionByNameOrId(core.CollectionNameOAuthRefreshTokens)
		if err != nil {
			return err
		}

		if col.Fields.GetByName("usedAt") == nil {
			col.Fields.Add(&core.DateField{Name: "usedAt", System: true})
		}
		if col.Fields.GetByName("parentId") == nil {
			col.Fields.Add(&core.TextField{Name: "parentId", System: true, Max: 100})
		}
		col.AddIndex("idx_oauthRefresh_parent", false, "parentId", "")

		return txApp.Save(col)
	}, func(txApp core.App) error {
		col, err := txApp.FindCollectionByNameOrId(core.CollectionNameOAuthRefreshTokens)
		if err != nil {
			return nil
		}

		col.RemoveIndex("idx_oauthRefresh_parent")
		col.Fields.RemoveByName("usedAt")
		col.Fields.RemoveByName("parentId")

		return txApp.Save(col)
	})
}
