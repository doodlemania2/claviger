package core

import "testing"

// A verified account that has no address is not an identity either (TDP-1047).
func TestDataExportEmailExpRefusals(t *testing.T) {
	t.Parallel()

	col := NewAuthCollection("exp_subjects")

	unverified := NewRecord(col)
	unverified.SetEmail("someone@x.test")

	if exp, problem := dataExportEmailExp(nil, unverified); exp != nil || problem != "the subject's email address is not verified" {
		t.Fatalf("unverified: %v %q", exp, problem)
	}

	noAddress := NewRecord(col)
	noAddress.SetVerified(true)

	if exp, problem := dataExportEmailExp(nil, noAddress); exp != nil || problem != "the subject has no email address" {
		t.Fatalf("no address: %v %q", exp, problem)
	}
}
