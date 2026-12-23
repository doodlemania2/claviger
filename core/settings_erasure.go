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
	// GraceDays replaces the instance's grace period: 0 to 30, unset (null)
	// keeps it.
	GraceDays *int `form:"graceDays" json:"graceDays"`

	// SkipEmail starts a deletion made on the hosted page /account/delete
	// without the emailed confirmation, when the person proved it with a
	// passkey or a fresh provider sign-in. It never applies to a password, or
	// to a request made another way.
	SkipEmail bool `form:"skipEmail" json:"skipEmail"`
}

// Validate makes ErasurePolicy validatable by implementing [validation.Validatable] interface.
func (p ErasurePolicy) Validate() error {
	return validation.ValidateStruct(&p,
		validation.Field(&p.GraceDays, validation.Min(0), validation.Max(ErasureMaxGraceDays)),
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

// ErasureGraceDaysFor returns the grace period of the accounts of a collection.
func ErasureGraceDaysFor(app App, col *Collection) int {
	if d := erasurePolicy(app, col).GraceDays; d != nil {
		return min(max(*d, 0), ErasureMaxGraceDays)
	}

	return ErasureGraceDays(app)
}

// ErasureGraceDays returns the effective grace period in days.
func ErasureGraceDays(app App) int {
	if d := app.Settings().Erasure.GraceDays; d != nil {
		return min(max(*d, 0), ErasureMaxGraceDays)
	}

	return ErasureDefaultGraceDays
}
