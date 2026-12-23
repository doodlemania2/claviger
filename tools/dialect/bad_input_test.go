package dialect

import (
	"errors"
	"fmt"
	"testing"
)

type stateErr string

func (e stateErr) Error() string    { return "pg" }
func (e stateErr) SQLState() string { return string(e) }

func TestIsBadInput(t *testing.T) {
	for err, want := range map[error]bool{
		stateErr("22021"): true, // a NUL byte in a text value
		stateErr("22P02"): true,
		stateErr("40001"): false,
		stateErr("08006"): false,
		errors.New("x"):   false,
	} {
		if got := IsBadInput(fmt.Errorf("wrapped: %w", err)); got != want {
			t.Errorf("%v: got %v", err, got)
		}
	}
	if IsBadInput(nil) {
		t.Error("nil")
	}
}
