package core

// The delete path of an engine whose DDL commits (MySQL) can only be reached
// through the public API on a MySQL server; the decision itself does not need
// one.
var DeleteCollectionDDLLast = deleteCollectionDDLLast
