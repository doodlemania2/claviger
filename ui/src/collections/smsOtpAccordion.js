// Fork-local (Claviger #178): sign in with a code sent by text message.
// The option object is created only once something is changed, so collections
// that never use it are saved exactly as before.
export function smsOtpAccordion(collection) {
    const uniqueId = "smsOtp_" + app.utils.randomString();

    const data = store({
        get config() {
            return collection.smsOtp || { enabled: false, allowedRegions: [] };
        },
    });

    function edit(fn) {
        if (!collection.smsOtp) {
            collection.smsOtp = { enabled: false, phoneField: "", allowedRegions: ["US"] };
        }
        fn(collection.smsOtp);
    }

    function textField(key, label, opts = {}) {
        return t.div(
            { className: opts.className || "col-sm-6" },
            t.div(
                { className: "field" },
                t.label({ htmlFor: uniqueId + "." + key, textContent: label }),
                t.input({
                    type: opts.type || "text",
                    id: uniqueId + "." + key,
                    name: "smsOtp." + key,
                    placeholder: opts.placeholder || "",
                    required: !!opts.required,
                    min: opts.min,
                    max: opts.max,
                    value: () => {
                        const v = data.config[key];
                        if (opts.read) return opts.read(v);
                        return v || "";
                    },
                    oninput: (e) => edit((c) => (c[key] = opts.write ? opts.write(e.target.value) : e.target.value)),
                }),
                () => {
                    if (!opts.hint) {
                        return;
                    }

                    return t.div({ className: "help-block", textContent: opts.hint });
                },
            ),
        );
    }

    const toInt = (v) => {
        const n = parseInt(v, 10);
        return Number.isFinite(n) ? n : 0;
    };

    return t.details(
        {
            pbEvent: "smsOtpAccordion",
            name: "auth-methods",
            className: "accordion sms-otp-accordion",
        },
        t.summary(
            null,
            t.i({ className: "ri-message-2-line", ariaHidden: true }),
            t.span({ className: "txt", textContent: "Text message code (SMS)" }),
            t.span({
                className: () => `label m-l-auto ${data.config.enabled ? "success" : ""}`,
                textContent: () => (data.config.enabled ? "Enabled" : "Disabled"),
            }),
            () => {
                if (!app.store.errors?.smsOtp) {
                    return;
                }

                return t.i({
                    className: "ri-error-warning-fill txt-danger",
                    ariaDescription: app.attrs.tooltip("Has errors", "left"),
                });
            },
        ),
        t.div(
            { className: "grid sm" },
            t.div(
                { className: "col-sm-12" },
                t.div(
                    { className: "field" },
                    t.input({
                        type: "checkbox",
                        id: uniqueId + ".enabled",
                        name: "smsOtp.enabled",
                        className: "switch",
                        checked: () => !!data.config.enabled,
                        onchange: (e) => edit((c) => (c.enabled = e.target.checked)),
                    }),
                    t.label({ htmlFor: uniqueId + ".enabled", textContent: "Enable" }),
                ),
            ),
            t.div(
                { className: "col-sm-12", hidden: () => !data.config.enabled },
                t.div(
                    { className: "grid sm" },
                    textField("phoneField", "Phone field", {
                        required: true,
                        placeholder: "phone",
                        hint: "A text field with a unique index. Numbers are stored in E.164 (+14155550123).",
                    }),
                    textField("verifiedField", "Verified field", {
                        required: true,
                        placeholder: "phoneVerified",
                        hint: "A bool field, set after a code sign-in and cleared when the number changes.",
                    }),
                    textField("allowedRegions", "Allowed countries", {
                        required: true,
                        placeholder: "US",
                        hint: "ISO codes, comma separated. Within +1, US, CA and the Caribbean are told apart; toll-free and premium numbers are never allowed.",
                        read: (v) => (Array.isArray(v) ? v.join(", ") : ""),
                        write: (v) =>
                            v
                                .split(",")
                                .map((s) => s.trim().toUpperCase())
                                .filter(Boolean),
                    }),
                    textField("length", "Code length", {
                        type: "number",
                        min: 4,
                        max: 10,
                        placeholder: "6",
                        read: (v) => v || "",
                        write: toInt,
                    }),
                    textField("duration", "Code lifetime (in seconds)", {
                        type: "number",
                        min: 60,
                        max: 1800,
                        placeholder: "300",
                        read: (v) => v || "",
                        write: toInt,
                    }),
                    textField("template", "Message", {
                        placeholder: "{OTP} is your {APP_NAME} sign-in code.",
                        hint: "Must contain {OTP}. A last line for phone autofill is added automatically, unless you switch it off below.",
                    }),
                    textField("senderName", "Sender name (optional)", {
                        className: "col-sm-12",
                        placeholder: "The name your texts come from",
                        hint: "US carriers require a consent line at the phone field. The hosted sign-in page always shows it, with this name or the app name when empty.",
                    }),
                    textField("termsUrl", "Terms link (optional)", {
                        type: "url",
                        placeholder: "https://example.com/terms",
                        hint: "Absolute https URL (http only for localhost), shown next to the consent line.",
                    }),
                    textField("privacyUrl", "Privacy link (optional)", {
                        type: "url",
                        placeholder: "https://example.com/privacy",
                        hint: "Absolute https URL (http only for localhost), shown next to the consent line.",
                    }),
                    t.div(
                        { className: "col-sm-12" },
                        t.div(
                            { className: "field" },
                            t.input({
                                type: "checkbox",
                                id: uniqueId + ".signUp",
                                name: "smsOtp.signUp",
                                className: "switch",
                                checked: () => !!data.config.signUp,
                                onchange: (e) => edit((c) => (c.signUp = e.target.checked)),
                            }),
                            t.label({
                                htmlFor: uniqueId + ".signUp",
                                textContent: "A new number creates an account",
                            }),
                        ),
                        t.div(
                            { className: "content txt-hint txt-sm" },
                            t.p(
                                null,
                                "Bypasses the create rule. The account gets the number, no email and a password nobody knows, so the email field must not be required.",
                            ),
                        ),
                    ),
                    t.div(
                        { className: "col-sm-12" },
                        t.div(
                            { className: "field" },
                            t.input({
                                type: "checkbox",
                                id: uniqueId + ".domainBound",
                                name: "smsOtp.domainBound",
                                className: "switch",
                                checked: () => data.config.domainBound !== false,
                                onchange: (e) => edit((c) => (c.domainBound = e.target.checked)),
                            }),
                            t.label({
                                htmlFor: uniqueId + ".domainBound",
                                textContent: "Add the phone autofill line (@host #code)",
                            }),
                        ),
                        t.div(
                            { className: "content txt-hint txt-sm" },
                            t.p(
                                null,
                                "On by default. Some US carriers filter a text that carries a host name (Twilio error 30007); switch it off to send the plain message, and the code is typed in.",
                            ),
                        ),
                    ),
                ),
            ),
            t.div(
                { className: "col-sm-12" },
                t.div(
                    { className: "content txt-hint txt-sm" },
                    t.p(
                        null,
                        "Sign in with a one-time code sent by text message, on the API and the hosted OpenID Connect sign-in page. Texts go through the provider in Settings > SMS. Each number gets at most 3 codes per 15 minutes and 10 per day.",
                    ),
                ),
            ),
        ),
    );
}
