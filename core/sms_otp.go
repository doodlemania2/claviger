package core

import (
	"errors"
	"net/url"
	"slices"
	"strings"

	"ganigeorgiev.com/pocketbase/dbx"
	validation "ganigeorgiev.com/pocketbase/ozzo-validation/v4"
	"github.com/doodlemania2/claviger/tools/hook"
	"github.com/doodlemania2/claviger/tools/sms"
)

// Fork-local (Claviger #178): sign in with a one-time code sent by text
// message. The switch lives on the auth collection, so every property on a
// shared instance decides for its own collection. The codes are kept in the
// _smsOtps system collection (not upstream's _otps, whose rows need an existing
// account: a code sent to a new number may create the account when it is used).

const (
	// CollectionNameSMSOTPs holds the outstanding text-message codes.
	CollectionNameSMSOTPs = "_smsOtps"

	// SessionAuthMethodSMS is the session auth method of a text-message code
	// sign-in (OIDC amr "sms", RFC 8176).
	SessionAuthMethodSMS = "sms"

	// DefaultSMSOTPTemplate is the message when the collection sets none.
	DefaultSMSOTPTemplate = "{OTP} is your {APP_NAME} sign-in code."

	smsOTPMaxTemplate = 300
)

// SMSOTPConfig is the "smsOtp" auth collection option.
type SMSOTPConfig struct {
	Enabled bool `form:"enabled" json:"enabled"`

	// PhoneField is the text field that holds the E.164 number. It must have a
	// unique index: the number finds the account.
	PhoneField string `form:"phoneField" json:"phoneField"`

	// VerifiedField is an optional bool field. A successful code sign-in sets
	// it, a change of the number clears it, and it becomes the
	// phone_number_verified claim.
	VerifiedField string `form:"verifiedField" json:"verifiedField,omitempty"`

	// AllowedRegions are the ISO 3166 codes (for example "US") a code may be
	// sent to. Within +1, US, CA and the other NANP regions are told apart by
	// area code, so allowing US does not allow the Caribbean.
	AllowedRegions []string `form:"allowedRegions" json:"allowedRegions"`

	// SignUp lets an unknown number create an account when its code is used.
	// It bypasses the collection's createRule: turning it on is the decision.
	SignUp bool `form:"signUp" json:"signUp,omitempty"`

	// Duration is how long a code is valid, in seconds (default 300).
	Duration int64 `form:"duration" json:"duration,omitempty"`

	// Length is the number of digits (default 6).
	Length int `form:"length" json:"length,omitempty"`

	// Template is the message text; {OTP} is required, {APP_NAME} optional.
	Template string `form:"template" json:"template,omitempty"`

	// SenderName is the name the texts come from (the registered brand). When
	// empty, the app name is used. The hosted sign-in page always shows the
	// carrier opt-in consent line under the phone field.
	SenderName string `form:"senderName" json:"senderName,omitempty"`

	// DomainBound turns the last line "@host #code" of the text on or off. It is
	// on when unset: phones use that line to offer the code for autofill on the
	// site only (Web OTP on Android, domain-bound codes on iOS), but some
	// carriers filter a text with a host name in it. Set it to false to send
	// the plain message.
	DomainBound *bool `form:"domainBound" json:"domainBound,omitempty"`

	// MaxSendsPerIPHour caps the codes one client address may have sent per hour
	// (every send costs money), MaxSendsPerHour the codes of the whole
	// collection. 0 uses the default (200 and 1000), -1 turns the cap off.
	MaxSendsPerIPHour int `form:"maxSendsPerIpHour" json:"maxSendsPerIpHour,omitempty"`
	MaxSendsPerHour   int `form:"maxSendsPerHour" json:"maxSendsPerHour,omitempty"`

	// TermsURL and PrivacyURL are optional absolute https links (http only for
	// localhost) shown after the consent line.
	TermsURL   string `form:"termsUrl" json:"termsUrl,omitempty"`
	PrivacyURL string `form:"privacyUrl" json:"privacyUrl,omitempty"`
}

// validSMSOTPLink accepts only an absolute https URL with a host and no
// credentials. Plain http is allowed for a loopback host (local development).
func validSMSOTPLink(v any) error {
	s, _ := v.(string)
	if s == "" {
		return nil
	}

	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.Hostname() == "" || u.User != nil {
		return errors.New("must be an absolute https URL without credentials")
	}

	switch u.Scheme {
	case "https":
		return nil
	case "http":
		switch u.Hostname() {
		case "localhost", "127.0.0.1", "::1":
			return nil
		}
	}

	return errors.New("must be an https URL (http is allowed only for localhost)")
}

// CodeDuration returns the validity of a code in seconds.
func (c SMSOTPConfig) CodeDuration() int64 {
	if c.Duration <= 0 {
		return 300
	}
	return c.Duration
}

// CodeLength returns the number of digits of a code.
func (c SMSOTPConfig) CodeLength() int {
	if c.Length <= 0 {
		return 6
	}
	return c.Length
}

// DomainBoundLine reports whether the text ends with the "@host #code" line
// (the default).
func (c SMSOTPConfig) DomainBoundLine() bool {
	return c.DomainBound == nil || *c.DomainBound
}

// MessageTemplate returns the template, or the default one.
func (c SMSOTPConfig) MessageTemplate() string {
	if strings.TrimSpace(c.Template) == "" {
		return DefaultSMSOTPTemplate
	}
	return c.Template
}

// AllowsRegion reports whether region is in AllowedRegions (case-insensitive).
func (c SMSOTPConfig) AllowsRegion(region string) bool {
	if region == "" {
		return false
	}
	return slices.ContainsFunc(c.AllowedRegions, func(r string) bool {
		return strings.EqualFold(strings.TrimSpace(r), region)
	})
}

// Validate checks the values that do not depend on the collection's fields.
func (c SMSOTPConfig) Validate() error {
	return validation.ValidateStruct(&c,
		validation.Field(&c.PhoneField, validation.When(c.Enabled, validation.Required), validation.Length(0, 100)),
		validation.Field(&c.AllowedRegions,
			validation.When(c.Enabled, validation.Required),
			validation.Each(validation.By(func(v any) error {
				if s, _ := v.(string); !IsPhoneRegion(s) {
					return errors.New("must be a supported ISO 3166 country code, for example US")
				}
				return nil
			})),
		),
		validation.Field(&c.Duration, validation.When(c.Duration != 0, validation.Min(int64(60)), validation.Max(int64(1800)))),
		validation.Field(&c.Length, validation.When(c.Length != 0, validation.Min(4), validation.Max(10))),
		validation.Field(&c.SenderName, validation.By(func(v any) error {
			s, _ := v.(string)
			if s != "" && strings.TrimSpace(s) == "" {
				return errors.New("must not be only whitespace")
			}
			return nil
		}), validation.Length(0, 100)),
		validation.Field(&c.MaxSendsPerIPHour, validation.Min(-1), validation.Max(1000000)),
		validation.Field(&c.MaxSendsPerHour, validation.Min(-1), validation.Max(1000000)),
		validation.Field(&c.TermsURL, validation.Length(0, 2000), validation.By(validSMSOTPLink)),
		validation.Field(&c.PrivacyURL, validation.Length(0, 2000), validation.By(validSMSOTPLink)),
		validation.Field(&c.Template, validation.Length(0, smsOTPMaxTemplate), validation.By(func(v any) error {
			if s, _ := v.(string); strings.TrimSpace(s) != "" && !strings.Contains(s, "{OTP}") {
				return errors.New("must contain {OTP}")
			}
			return nil
		})),
	)
}

// validateSMSOTP checks the option against the collection's own fields.
func (o *collectionAuthOptions) validateSMSOTP(cv *collectionValidator) error {
	c := o.SMSOTP
	if !c.Enabled || cv.new == nil {
		return nil
	}

	fail := func(field, code, msg string) error {
		return validation.Errors{"smsOtp": validation.Errors{field: validation.NewError(code, msg)}}
	}

	phone, ok := cv.new.Fields.GetByName(c.PhoneField).(*TextField)
	if !ok || phone == nil {
		return fail("phoneField", "validation_sms_otp_phone_field", "Must be the name of a text field of the collection.")
	}

	if !smsOTPHasUniqueIndex(cv.new, c.PhoneField) {
		return fail("phoneField", "validation_sms_otp_phone_unique",
			"The phone field needs a unique index (one account per number).")
	}

	// required: the first code sign-in uses it to tell a never-proved account
	// (possibly pre-created by someone else) from a proved one
	if f, ok := cv.new.Fields.GetByName(c.VerifiedField).(*BoolField); !ok || f == nil {
		return fail("verifiedField", "validation_sms_otp_verified_field", "Must be the name of a bool field of the collection.")
	}

	if c.SignUp {
		if f, ok := cv.new.Fields.GetByName(FieldNameEmail).(*EmailField); ok && f != nil && f.Required {
			return fail("signUp", "validation_sms_otp_signup_email",
				"Sign-up by phone creates accounts without an email address, so the email field must not be required.")
		}
	}

	return nil
}

func smsOTPHasUniqueIndex(c *Collection, field string) bool {
	for _, idx := range c.Indexes {
		if indexIsUniqueOnColumn(idx, field) {
			return true
		}
	}
	return false
}

// indexIsUniqueOnColumn reports whether a CREATE INDEX statement is a unique
// index on exactly that one column (with or without quoting, any collation).
func indexIsUniqueOnColumn(idx, column string) bool {
	s := strings.ToUpper(strings.Join(strings.Fields(idx), " "))
	if !strings.HasPrefix(s, "CREATE UNIQUE INDEX") {
		return false
	}

	open := strings.Index(idx, "(")
	end := strings.LastIndex(idx, ")")
	if open < 0 || end <= open {
		return false
	}

	cols := strings.Split(idx[open+1:end], ",")
	if len(cols) != 1 {
		return false
	}

	name := strings.Fields(strings.TrimSpace(cols[0]))
	if len(name) == 0 {
		return false
	}

	return strings.Trim(name[0], "`\"[]") == column
}

// registerSMSOTPHooks clears the verified flag when the number changes
// (unless the same save sets the flag on purpose) and drops the codes of a
// deleted account.
func (app *BaseApp) registerSMSOTPHooks() {
	app.OnRecordUpdate().Bind(&hook.Handler[*RecordEvent]{
		Id: "__clavigerSMSOTPVerified__",
		Func: func(e *RecordEvent) error {
			col := e.Record.Collection()
			if col == nil || !col.IsAuth() {
				return e.Next()
			}

			c := col.SMSOTP
			if c.PhoneField == "" || c.VerifiedField == "" {
				return e.Next()
			}

			emptied := clearSMSOTPVerifiedOnChange(e.App, e.Record, c)

			if err := e.Next(); err != nil {
				return err
			}

			// an emptied number forgets the proof (the account is open to a
			// first proof again), but only once the save went through
			if emptied {
				_ = DeleteSMSNumberProof(e.App, e.Record)
			}

			return nil
		},
		Priority: -99,
	})

	app.OnRecordAfterDeleteSuccess().Bind(&hook.Handler[*RecordEvent]{
		Id: "__clavigerSMSOTPCleanup__",
		Func: func(e *RecordEvent) error {
			if col := e.Record.Collection(); col != nil && col.IsAuth() && col.SMSOTP.PhoneField != "" {
				_, _ = e.App.NonconcurrentDB().Delete(CollectionNameSMSOTPs, dbx.HashExp{
					"collectionRef": col.Id, "recordRef": e.Record.Id,
				}).Execute()
				_, _ = e.App.NonconcurrentDB().Delete(CollectionNameSMSOTPProofs, dbx.HashExp{
					"collectionRef": col.Id, "recordRef": e.Record.Id,
				}).Execute()
			}

			return e.Next()
		},
		Priority: 99,
	})
}

// SignInSMSSender returns the sender for sign-in codes: the configured one,
// or a test's fake from [SMSSenderStoreKey], like [RecoverySMSSender].
func SignInSMSSender(app App) (sms.Sender, error) {
	return RecoverySMSSender(app)
}

// clearSMSOTPVerifiedOnChange clears the verified flag when the number changed
// (unless the same save sets the flag on purpose) and reports whether the
// number was emptied. When a proved number is replaced, the account's proof row is written first, so the first code on the
// new number does not read as a pre-created account (best effort, it never
// blocks the save).
func clearSMSOTPVerifiedOnChange(app App, record *Record, c SMSOTPConfig) (emptied bool) {
	original := record.Original()

	if original.GetString(c.PhoneField) == record.GetString(c.PhoneField) {
		return false
	}

	emptied = record.GetString(c.PhoneField) == ""

	// the proof of a number that was proved is written whenever it is replaced,
	// before the early return below: a retried transaction runs this again with
	// the flag already cleared in memory and its first proof row rolled back
	if original.GetBool(c.VerifiedField) && !emptied {
		_ = RecordSMSNumberProof(app, record)
	}

	if original.GetBool(c.VerifiedField) != record.GetBool(c.VerifiedField) {
		return emptied
	}

	record.Set(c.VerifiedField, false)

	return emptied
}
