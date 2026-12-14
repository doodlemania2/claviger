package core

import "slices"

// scimGroupTagsWithout returns the tags without the one a group of that name
// granted. A group never granted a pastoral tag, so leaving it never takes one
// back; ok is false when nothing changes.
func scimGroupTagsWithout(tags []string, groupName string) ([]string, bool) {
	i := slices.Index(tags, groupName)
	if i < 0 || slices.Contains(PastoralTags, groupName) {
		return tags, false
	}

	return slices.Delete(tags, i, i+1), true
}
