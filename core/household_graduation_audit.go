package core

import "context"

// writeHouseholdGraduationAudit audits the graduation of a minor to an adult.
func writeHouseholdGraduationAudit(app App, ctx context.Context, m *Record, orgId string, age int) error {
	if !auditAvailable(app) {
		return nil
	}

	meta := map[string]any{"household": m.GetString("household"), "graduationAge": age}
	if orgId != "" {
		meta["orgId"] = orgId
	}

	entry := &AuditEntry{
		Action:         AuditActionHouseholdGraduated,
		CollectionId:   m.Collection().Id,
		CollectionName: CollectionNameHouseholdMembers,
		RecordId:       m.Id,
		ChangedFields:  []string{"isMinor"},
		Before:         map[string]any{"isMinor": true},
		After:          map[string]any{"isMinor": false},
		Meta:           meta,
	}
	applyAuditContext(ctx, entry)

	return WriteAuditEntry(app, ctx, entry, m)
}
