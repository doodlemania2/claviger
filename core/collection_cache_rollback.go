package core

// reloadCollectionsCacheOnRollback (fork, #106) registers, when app runs inside
// a transaction, a restoration that reloads the collections cache from the
// committed state once an attempt of that transaction has rolled back.
//
// The collection save/delete execute hooks reload the cache in a defer, which
// inside an outer transaction caches uncommitted state. The After*Error hooks
// used to undo that, but a retried attempt drops them, so the next attempt
// would see the new shape as the "old" collection and skip the table sync.
func reloadCollectionsCacheOnRollback(app App) {
	base, ok := app.(*BaseApp)
	if !ok || base.txInfo == nil || base.txInfo.parent == nil || base.txInfo.isForAuxDB {
		return
	}

	parent := base.txInfo.parent
	base.txInfo.OnRollback(func() {
		if err := parent.ReloadCachedCollections(); err != nil {
			parent.Logger().Warn("Failed to reload collections cache after rollback", "error", err)
		}
	})
}
