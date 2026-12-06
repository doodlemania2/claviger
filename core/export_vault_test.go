package core

// Test-only exports for the author vault: the helpers below are unexported
// because only SaveVaultKey and the hooks call them, but their error branches
// (a lost race, a metadata-only read) cannot be reached through the public API
// on SQLite, where a transaction already serializes writers.
var (
	ClaimVaultRow    = claimVaultRow
	CheckVaultExpect = checkVaultExpect
	SealedReadMeta   = sealedReadMeta
)

var AuditSealedNoteReads = auditSealedNoteReads
