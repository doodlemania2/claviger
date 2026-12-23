package core

// checkDraftFields refuses the changes a draft may not get by a plain save: the
// org (the update rule only looks at the org the draft is in, so staff of one
// org could put entries into the register of another) and the managed fields.
func checkDraftFields(cfg *PermanentConfig, changed []string, managedAllowed bool) error {
	for _, f := range changed {
		if f == "org" {
			return registerRefuse("An entry cannot move to another organization. Delete the draft and create it there.")
		}

		if !managedAllowed && cfg.isManaged(f) {
			return registerRefuse("The field %q is set by finalizing the entry and cannot be written directly.", f)
		}
	}

	return nil
}
