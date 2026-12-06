package core

import (
	"errors"
	"testing"

	validation "ganigeorgiev.com/pocketbase/ozzo-validation/v4"
)

func TestIsVaultKeyUniqueErr(t *testing.T) {
	uniq := validation.Errors{"user": validation.NewError("validation_not_unique", "Value must be unique")}
	other := validation.Errors{"user": validation.NewError("validation_required", "required")}

	if !isVaultKeyUniqueErr(uniq) {
		t.Fatal("a unique violation on user must be recognized")
	}
	if isVaultKeyUniqueErr(other) || isVaultKeyUniqueErr(errors.New("boom")) || isVaultKeyUniqueErr(nil) {
		t.Fatal("other errors must not be taken for a unique violation")
	}
}
