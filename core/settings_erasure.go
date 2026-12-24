package core

import (
	validation "ganigeorgiev.com/pocketbase/ozzo-validation/v4"
)

// Fork-local (Claviger #88, 88-4): the erasure settings.

const (
	// ErasureDefaultGraceDays is the grace period between the confirmation of
	// an erasure and the job (spec 10.6, owner decision 2026-11-14).
	ErasureDefaultGraceDays = 14

	// ErasureMaxGraceDays is the longest grace period that can be set.
	ErasureMaxGraceDays = 30
)

// ErasureConfig defines how erasure requests are handled.
type ErasureConfig struct {
	// GraceDays is how long an account stays locked (and the erasure can be
	// cancelled) after the request was confirmed: 0 to 30. Left unset (null) it
	// is 14. 0 is a real value: the job starts at once.
	GraceDays *int `form:"graceDays" json:"graceDays"`

	// Collections overrides the handling for the accounts of one auth
	// collection, by its name. A collection that is not listed keeps the
	// defaults: the instance's grace period and the emailed confirmation.
	Collections map[string]ErasurePolicy `form:"collections" json:"collections,omitempty"`
}

// ErasurePolicy is how the accounts of one auth collection are erased.
type ErasurePolicy struct {
	// GraceDays replaces the instance's grace period for a deletion made on the
	// hosted page: 0 to 30, unset (null) keeps it.
	GraceDays *int `form:"graceDays" json:"graceDays"`

	// SkipEmail starts a deletion made on the hosted page /account/delete
	// without the emailed confirmation, when the proof is strong: a passkey, or
	// a sign-in the provider says was made just now. With GraceDays 0 such a
	// deletion is immediate.
	SkipEmail bool `form:"skipEmail" json:"skipEmail"`

	// WaitDays lets a waiting period take the place of the emailed confirmation
	// when the proof is not strong: 1 to 30 days in which the account is locked
	// and the person can cancel. The email is then only a notice. 0 (unset)
	// turns it off, so the emailed link is needed. It never applies to a sign-in
	// that was connected to the account recently. A new passkey waits 30 days.
	WaitDays int `form:"waitDays" json:"waitDays"`
}

// Validate makes ErasurePolicy validatable by implementing [validation.Validatable] interface.
func (p ErasurePolicy) Validate() error {
	return validation.ValidateStruct(&p,
		validation.Field(&p.GraceDays, validation.Min(0), validation.Max(ErasureMaxGraceDays)),
		validation.Field(&p.WaitDays, validation.Min(0), validation.Max(ErasureMaxGraceDays)),
	)
}

// Validate makes ErasureConfig validatable by implementing [validation.Validatable] interface.
func (c ErasureConfig) Validate() error {
	return validation.ValidateStruct(&c,
		validation.Field(&c.GraceDays, validation.Min(0), validation.Max(ErasureMaxGraceDays)),
		validation.Field(&c.Collections),
	)
}

// erasurePolicy returns the settings of the collection (the zero value when it
// has none).
func erasurePolicy(app App, col *Collection) ErasurePolicy {
	return app.Settings().Erasure.Collections[col.Name]
}

// ErasureGraceDays returns the effective grace period in days.
func ErasureGraceDays(app App) int {
	if d := app.Settings().Erasure.GraceDays; d != nil {
		return min(max(*d, 0), ErasureMaxGraceDays)
	}

	return ErasureDefaultGraceDays
}
