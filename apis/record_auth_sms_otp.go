package apis

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	validation "ganigeorgiev.com/pocketbase/ozzo-validation/v4"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/routine"
	"github.com/doodlemania2/claviger/tools/security"
	"github.com/doodlemania2/claviger/tools/sms"
	"github.com/doodlemania2/claviger/tools/store"
)

// Fork-local (Claviger #178): sign in with a one-time code sent by text
// message.
//
//	POST /api/collections/{c}/request-sms-otp   {phone}           -> {otpId}
//	POST /api/collections/{c}/auth-with-sms-otp {otpId, code}     -> the auth response
//
// The number is normalized to E.164 (a national number is read in the first
// allowed region) and must fall in one of the collection's allowed regions. An
// unknown number gets the same answer as a known one; with sign-up on, its
// code creates the account when it is used.

const (
	smsOTPSendTimeout = 30 * time.Second

	// smsOTPMaxAttempts wrong codes end the code.
	smsOTPMaxAttempts = 5
)

var (
	// per number, whatever the client address: what a sign-in needs and no
	// more, since every send costs money and may go to someone else's phone
	smsOTPPerNumberShort = core.RateLimitRule{MaxRequests: 3, Duration: 900}
	smsOTPPerNumberDay   = core.RateLimitRule{MaxRequests: 10, Duration: 86400}
)

// smsOTPCodeHash binds the code to the collection and the number.
func smsOTPCodeHash(collectionId, phone, code string) string {
	return security.SHA256(collectionId + ":" + phone + ":" + code)
}

// allowKeyed is the persistent rate limiter of checkRateLimit, keyed by key
// instead of the client address.
func allowKeyed(e *core.RequestEvent, rtId, key string, rule core.RateLimitRule) bool {
	rateLimiters, _ := e.App.Store().GetOrSet(rateLimitersStoreKey, func() any {
		return initRateLimitersStore(e.App)
	}).(*store.Store[string, *rateLimiter])
	if rateLimiters == nil {
		return true
	}

	rt := rateLimiters.GetOrSet(rtId, func() *rateLimiter {
		return newPersistentRateLimiter(rateLimitStoreFor(e.App), rtId, rule.MaxRequests, rule.Duration, 1800)
	})
	if rt == nil {
		return true
	}

	return rt.isAllowed(key)
}

type requestSMSOTPForm struct {
	Phone string `form:"phone" json:"phone"`
}

func recordRequestSMSOTP(e *core.RequestEvent) error {
	collection, err := findAuthCollection(e)
	if err != nil {
		return err
	}

	cfg := collection.SMSOTP
	if !cfg.Enabled {
		return e.ForbiddenError("The collection is not configured to allow sign-in by text message.", nil)
	}

	form := &requestSMSOTPForm{}
	if err = e.BindBody(form); err != nil {
		return firstApiError(err, e.BadRequestError("An error occurred while loading the submitted data.", err))
	}

	phone := ""
	if len(cfg.AllowedRegions) > 0 {
		phone = core.NormalizePhoneRegion(form.Phone, cfg.AllowedRegions[0])
	}
	if phone == "" {
		return e.BadRequestError("", validation.Errors{
			"phone": validation.NewError("validation_invalid_phone", "Must be a valid phone number."),
		})
	}

	if !cfg.AllowsRegion(core.PhoneRegionOf(phone)) {
		return e.BadRequestError("", validation.Errors{
			"phone": validation.NewError("validation_sms_otp_region", "Codes cannot be sent to this number."),
		})
	}

	beginCodeSend(e)

	sender, err := core.SignInSMSSender(e.App)
	if err != nil {
		return e.Error(http.StatusServiceUnavailable, "Text messages are not configured.", err)
	}

	if !e.HasSuperuserAuth() && !smsOTPSendAllowed(e, collection, phone) {
		return e.TooManyRequestsError("Too many codes were sent. Please try again later.", nil)
	}

	record, err := e.App.FindFirstRecordByData(collection, cfg.PhoneField, phone)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return e.InternalServerError("", err)
	}

	// the same answer for every number: no text for an unknown number when
	// sign-up is off, for a banned account, nor once the collection's hourly
	// budget is spent (it pays for texts that are queued, not for requests, so
	// it is spent only after the other two are ruled out; a 429 here would tell
	// a known number from an unknown one)
	if (record == nil && !cfg.SignUp) || (record != nil && core.IsBanned(e.App, record)) ||
		!smsOTPCollectionBudgetAllowed(e, collection) {
		return e.JSON(http.StatusOK, map[string]string{"otpId": core.GenerateDefaultRandomId()})
	}

	row, code, err := storeSMSOTP(e, collection, record, phone)
	if err != nil {
		return e.InternalServerError("", err)
	}

	codeQueued(e)

	body := smsOTPMessage(e.App, cfg, code)
	app := e.App
	routine.FireAndForget(func() {
		ctx, cancel := context.WithTimeout(context.Background(), smsOTPSendTimeout)
		defer cancel()

		if err := countCodeSent(sender.Send(ctx, &sms.Message{To: phone, Body: body})); err != nil {
			app.Logger().Error("Failed to send the sign-in code by text message",
				"error", err, "to", sms.MaskNumber(phone), "collection", collection.Name)
			_ = app.Delete(row)
		}
	})

	return e.JSON(http.StatusOK, map[string]string{"otpId": row.Id})
}

// smsOTPMessage renders the text. A last line "@host #code" lets phones offer
// the code for autofill on that site only (WebOTP / iOS domain-bound codes);
// the collection option domainBound=false leaves it out.
func smsOTPMessage(app core.App, cfg core.SMSOTPConfig, code string) string {
	body := strings.NewReplacer("{OTP}", code, "{APP_NAME}", app.Settings().Meta.AppName).Replace(cfg.MessageTemplate())

	if !cfg.DomainBoundLine() {
		return body
	}

	if u, err := url.Parse(app.Settings().Meta.AppURL); err == nil && u.Hostname() != "" && u.Scheme == "https" {
		body += "\n\n@" + u.Hostname() + " #" + code
	}

	return body
}

type authWithSMSOTPForm struct {
	OTPId string `form:"otpId" json:"otpId"`
	Code  string `form:"code" json:"code"`
}

func (form *authWithSMSOTPForm) validate() error {
	return validation.ValidateStruct(form,
		validation.Field(&form.OTPId, validation.Required, validation.Length(1, 255)),
		validation.Field(&form.Code, validation.Required, validation.Length(1, 20)),
	)
}

func recordAuthWithSMSOTP(e *core.RequestEvent) error {
	collection, err := findAuthCollection(e)
	if err != nil {
		return err
	}

	cfg := collection.SMSOTP
	if !cfg.Enabled {
		return e.ForbiddenError("The collection is not configured to allow sign-in by text message.", nil)
	}

	form := &authWithSMSOTPForm{}
	if err = e.BindBody(form); err != nil {
		return firstApiError(err, e.BadRequestError("An error occurred while loading the submitted data.", err))
	}
	if err = form.validate(); err != nil {
		return firstApiError(err, e.BadRequestError("An error occurred while validating the submitted data.", err))
	}

	beginSignIn(e, collection)

	// one generic answer for every failure (no code or account enumeration)
	invalid := func(reason string) error {
		return e.BadRequestError("Invalid or expired code.", errors.New(reason))
	}

	if !smsOTPAttemptAllowed(e, form.OTPId) {
		return e.TooManyRequestsError("Too many attempts, please ask for a new code.", nil)
	}

	row, reason := checkSMSOTPCode(e, collection, form)
	if reason != "" {
		return invalid(reason)
	}

	// single use, whatever happens next
	if err := signInFault(e, e.App.Delete(row)); err != nil {
		return invalid("the code was already used")
	}

	record, err := smsOTPAccount(e, collection, row.GetString("recordRef"), row.GetString("phone"))
	if err != nil {
		return invalid(err.Error())
	}

	if err := signInFault(e, markSMSOTPPhoneVerified(e, cfg, record)); err != nil {
		return firstApiError(err, invalid("the number could not be marked verified"))
	}

	e.Set(core.RequestEventKeyInfoContext, core.RequestInfoContextOTP)

	return RecordAuthResponse(e, record, core.SessionAuthMethodSMS, nil)
}

// smsOTPAccount returns the account a used code signs in: the one it was sent
// for (still holding that number), or, for a code sent to a new number, the
// account that has the number by now or a new one when sign-up is on.
func smsOTPAccount(e *core.RequestEvent, collection *core.Collection, recordRef, phone string) (*core.Record, error) {
	cfg := collection.SMSOTP

	if recordRef != "" {
		record, err := e.App.FindRecordById(collection, recordRef)
		if signInFault(e, err) != nil {
			return nil, errors.New("the account is gone")
		}
		if record.GetString(cfg.PhoneField) != phone {
			return nil, errors.New("the account's number changed after the code was sent")
		}
		return record, nil
	}

	if existing, err := e.App.FindFirstRecordByData(collection, cfg.PhoneField, phone); err == nil {
		return existing, nil
	}

	if !cfg.SignUp {
		return nil, errors.New("sign-up by phone is off")
	}

	record := core.NewRecord(collection)
	record.Set(cfg.PhoneField, phone)
	if cfg.VerifiedField != "" {
		record.Set(cfg.VerifiedField, true)
	}
	record.SetRandomPassword()

	if err := e.App.WithContext(auditContextAs(e, record)).Save(record); err != nil {
		// a concurrent sign-up of the same number won the unique index
		if existing, ferr := e.App.FindFirstRecordByData(collection, cfg.PhoneField, phone); ferr == nil {
			return existing, nil
		}
		return nil, errors.New("could not create the account: " + signInFault(e, err).Error())
	}

	return record, nil
}
