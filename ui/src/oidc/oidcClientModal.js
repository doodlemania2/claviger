// Fork-local (Claviger #71): create/edit an OAuth client. A new or rotated
// client secret is shown exactly once.

window.app = window.app || {};
window.app.modals = window.app.modals || {};

window.app.modals.openOidcClientModal = function(client, settings = {}) {
    const modal = oidcClientModal(client, settings);
    document.body.appendChild(modal);
    app.modals.open(modal);
};

window.app.modals.openOidcClientSecret = function(clientId, secret) {
    const modal = oidcSecretModal(clientId, secret);
    document.body.appendChild(modal);
    app.modals.open(modal);
};

const lines = (text) => text.split(/[\s,]+/).map((v) => v.trim()).filter(Boolean);

function oidcClientModal(client, settings) {
    // unique per modal: see orgFormModal.js (a closing modal keeps its ids in the DOM for a moment)
    const formId = "form_" + app.utils.randomString();
    const isNew = !client?.id;

    const data = store({
        isSaving: false,
        collections: [],
        name: client?.name || "",
        authCollection: client?.authCollection || "users",
        public: !!client?.public,
        firstParty: !!client?.firstParty,
        allowDeviceFlow: !!client?.allowDeviceFlow,
        requireFreshSignIn: !!client?.requireFreshSignIn,
        requirePkce: client ? !!client.requirePkce : true,
        redirectUris: (client?.redirectUris || []).join("\n"),
        postLogoutUris: (client?.postLogoutUris || []).join("\n"),
        scopes: (client?.scopes || []).join(" "),
        accessTokenType: client?.accessTokenType || "jwt",
        signingAlg: client?.signingAlg || "RS256",
        idTokenSeconds: client?.idTokenSeconds ? String(client.idTokenSeconds) : "",
        refreshGraceSeconds: client?.refreshGraceSeconds ? String(client.refreshGraceSeconds) : "",
        logoUri: client?.logoUri || "",
        accentColor: client?.accentColor || "",
        clientId: "",
        secret: "",
        createdClientId: "",
        templates: [],
        templateId: "",
        ackClaims: false,
        appliedTemplate: "",
        errors: {},
    });

    // values for the {placeholders} of the chosen template (plain object: the inputs are rebuilt per template)
    let placeholderValues = {};

    const currentTemplate = () => data.templates.find((tpl) => tpl.id == data.templateId);

    async function loadTemplates() {
        try {
            data.templates = await app.pb.send("/api/oidc/client-templates", { requestKey: "oidc_templates" });
        } catch (err) {
            data.templates = [];
        }
    }

    function fillPlaceholders(text) {
        return text.replace(/\{([a-z][a-z0-9_]*)\}/g, (m, key) => (placeholderValues[key] || "").trim() || m);
    }

    function missingPlaceholders(tpl) {
        return (tpl.placeholders || []).filter((p) => !(placeholderValues[p.key] || "").trim());
    }

    function applyTemplate() {
        const tpl = currentTemplate();
        if (!tpl || !data.ackClaims || missingPlaceholders(tpl).length) {
            return;
        }
        data.name = data.name.trim() || tpl.name;
        data.public = !!tpl.public;
        data.firstParty = !!tpl.firstParty;
        data.requirePkce = !!tpl.requirePkce;
        data.redirectUris = (tpl.redirectUris || []).map(fillPlaceholders).join("\n");
        data.postLogoutUris = (tpl.postLogoutUris || []).map(fillPlaceholders).join("\n");
        data.scopes = (tpl.scopes || []).join(" ");
        data.accessTokenType = tpl.accessTokenType || "jwt";
        data.signingAlg = tpl.signingAlg || "RS256";
        data.idTokenSeconds = tpl.idTokenSeconds ? String(tpl.idTokenSeconds) : "";
        data.appliedTemplate = tpl.name;
    }

    function templatePanel() {
        const tpl = currentTemplate();
        if (!tpl) {
            return null;
        }
        return t.div(
            { className: "oidc-template-panel m-b-10" },
            t.p({ className: "txt-hint" }, tpl.description),
            !tpl.verified
                ? t.div(
                    { className: "alert warning m-b-10" },
                    "Not yet verified end to end. This preset is written from the vendor's public documentation. Test it with a non-production account first.",
                )
                : null,
            ...(tpl.placeholders || []).map((p) =>
                t.div(
                    { className: "field m-b-10" },
                    t.input({
                        type: "text",
                        id: "oidc_ph_" + p.key,
                        placeholder: p.example || "",
                        value: placeholderValues[p.key] || "",
                        oninput: (e) => {
                            placeholderValues[p.key] = e.target.value;
                        },
                    }),
                    t.label({ htmlFor: "oidc_ph_" + p.key }, p.label),
                    p.hint ? t.div({ className: "field-help" }, p.hint) : null,
                )
            ),
            t.div({ className: "txt-bold m-b-5" }, "Claims sent to " + (tpl.vendor || tpl.name)),
            t.ul(
                { className: "oidc-template-claims m-b-10" },
                ...(tpl.claims || []).map((c) =>
                    t.li(null, t.code(null, c.name), " (scope ", t.code(null, c.scope), "): ", c.description)
                ),
            ),
            t.div(
                { className: "field m-b-10" },
                t.input({
                    type: "checkbox",
                    id: "oidc_ackClaims",
                    className: "switch",
                    checked: () => data.ackClaims,
                    onchange: (e) => data.ackClaims = e.target.checked,
                }),
                t.label(
                    { htmlFor: "oidc_ackClaims" },
                    "I understand these details about each member who signs in leave Claviger for this third party",
                ),
            ),
            t.button(
                {
                    type: "button",
                    className: "btn secondary",
                    disabled: () => !data.ackClaims,
                    onclick: applyTemplate,
                },
                t.span({ className: "txt" }, "Apply template"),
            ),
        );
    }

    function templatePicker() {
        return t.div(
            { className: "col-12 oidc-template-picker" },
            t.div(
                { className: "field" },
                t.select(
                    {
                        id: "oidc_template",
                        value: () => data.templateId,
                        onchange: (e) => {
                            data.templateId = e.target.value;
                            data.ackClaims = false;
                            placeholderValues = {};
                        },
                    },
                    t.option({ value: "" }, "Blank client"),
                    () => data.templates.map((tpl) => t.option({ value: tpl.id }, tpl.name)),
                ),
                t.label({ htmlFor: "oidc_template" }, "Start from a template"),
                t.div({ className: "field-help" }, "Presets for common church software. Review the claims, then the form below is filled in."),
            ),
            () => templatePanel(),
            () => data.appliedTemplate
                ? t.div({ className: "alert success m-b-10" }, `Template "${data.appliedTemplate}" applied. Review the fields below, then create the client.`)
                : null,
        );
    }

    async function loadCollections() {
        try {
            const all = await app.pb.collections.getFullList({ filter: "type = 'auth'", requestKey: "oidc_cols" });
            data.collections = all.map((c) => c.name).filter((n) => n != "_superusers");
        } catch (err) {
            data.collections = ["users"];
        }
    }

    async function save() {
        data.isSaving = true;
        data.errors = {};

        const body = {
            name: data.name.trim(),
            authCollection: data.authCollection,
            firstParty: data.firstParty,
            allowDeviceFlow: data.allowDeviceFlow,
            requireFreshSignIn: data.requireFreshSignIn,
            requirePkce: data.public ? true : data.requirePkce,
            redirectUris: lines(data.redirectUris),
            postLogoutUris: lines(data.postLogoutUris),
            scopes: lines(data.scopes),
            accessTokenType: data.accessTokenType,
            signingAlg: data.signingAlg,
            idTokenSeconds: Number.parseInt(data.idTokenSeconds, 10) || 0,
            refreshGraceSeconds: Number.parseInt(data.refreshGraceSeconds, 10) || 0,
            logoUri: data.logoUri.trim(),
            accentColor: data.accentColor.trim(),
        };

        try {
            if (isNew) {
                body.public = data.public;
                if (data.clientId.trim()) {
                    body.clientId = data.clientId.trim();
                }
                const res = await app.pb.send("/api/oidc/clients", { method: "POST", body });
                settings.onsave?.(res);
                if (res.clientSecret) {
                    data.createdClientId = res.clientId;
                    data.secret = res.clientSecret;
                } else {
                    app.toasts.success("Client created.");
                    app.modals.close();
                }
            } else {
                const res = await app.pb.collection("_oauthClients").update(client.id, body);
                settings.onsave?.(res);
                app.toasts.success("Client saved.");
                app.modals.close();
            }
        } catch (err) {
            data.errors = err?.response?.data || {};
            if (!Object.keys(data.errors).length) {
                app.checkApiError(err);
            }
        }

        data.isSaving = false;
    }

    function field(id, label, input, hint) {
        return t.div(
            { className: () => `field ${data.errors[id] ? "error" : ""}` },
            input,
            t.label({ htmlFor: "oidc_" + id }, label),
            () => data.errors[id] ? t.div({ className: "field-help txt-danger" }, data.errors[id].message) : null,
            hint ? t.div({ className: "field-help" }, hint) : null,
        );
    }

    function toggleField(id, label, key, hint, disabled) {
        return t.div(
            { className: "field" },
            t.input({
                type: "checkbox",
                id: "oidc_" + id,
                className: "switch",
                checked: () => data[key],
                disabled: disabled || false,
                onchange: (e) => data[key] = e.target.checked,
            }),
            t.label({ htmlFor: "oidc_" + id }, label),
            hint ? t.div({ className: "field-help" }, hint) : null,
        );
    }

    return t.div(
        {
            pbEvent: "oidcClientModal",
            className: "modal oidc-modal",
            onbeforeopen: (el) => {
                loadCollections();
                if (isNew) {
                    loadTemplates();
                }
                settings.onbeforeopen?.(el);
            },
            onafteropen: (el) => settings.onafteropen?.(el),
            onafterclose: (el) => {
                settings.onafterclose?.(el);
                el?.remove();
            },
        },
        t.header({ className: "modal-header" }, t.h5(null, isNew ? "New OAuth client" : "Edit OAuth client")),
        t.div({ className: "modal-content" }, () => {
            if (data.secret) {
                return t.div(
                    null,
                    t.div(
                        { className: "alert warning m-b-10" },
                        "Copy the client secret now. It is shown only once and cannot be retrieved later (you can generate a new one).",
                    ),
                    t.div(
                        { className: "field" },
                        t.input({ type: "text", id: "oidc_created_id", readOnly: true, value: data.createdClientId }),
                        t.label({ htmlFor: "oidc_created_id" }, "Client ID"),
                        t.div({ className: "field-addon" }, app.components.copyButton(data.createdClientId)),
                    ),
                    t.div(
                        { className: "field" },
                        t.input({ type: "text", id: "oidc_created_secret", readOnly: true, value: data.secret }),
                        t.label({ htmlFor: "oidc_created_secret" }, "Client secret"),
                        t.div({ className: "field-addon" }, app.components.copyButton(data.secret)),
                    ),
                );
            }

            return t.form(
                {
                    id: formId,
                    className: "grid",
                    onsubmit: (e) => {
                        e.preventDefault();
                        save();
                    },
                },
                isNew ? templatePicker() : null,
                field(
                    "name",
                    "Name",
                    t.input({
                        type: "text",
                        id: "oidc_name",
                        required: true,
                        value: () => data.name,
                        oninput: (e) => data.name = e.target.value,
                    }),
                    "Shown to users on the consent screen.",
                ),
                field(
                    "authCollection",
                    "Users sign in from",
                    t.select(
                        {
                            id: "oidc_authCollection",
                            value: () => data.authCollection,
                            onchange: (e) => data.authCollection = e.target.value,
                        },
                        () => (data.collections.length ? data.collections : [data.authCollection]).map((n) => t.option({ value: n }, n)),
                    ),
                    "Each client is tied to one auth collection.",
                ),
                field(
                    "redirectUris",
                    "Redirect URIs (one per line)",
                    t.textarea({
                        id: "oidc_redirectUris",
                        rows: 3,
                        required: true,
                        placeholder: "https://app.example.com/callback",
                        value: () => data.redirectUris,
                        oninput: (e) => data.redirectUris = e.target.value,
                    }),
                    "Exact match. https only (http://localhost for development).",
                ),
                field(
                    "postLogoutUris",
                    "Post logout redirect URIs (one per line)",
                    t.textarea({
                        id: "oidc_postLogoutUris",
                        rows: 2,
                        value: () => data.postLogoutUris,
                        oninput: (e) => data.postLogoutUris = e.target.value,
                    }),
                ),
                field(
                    "scopes",
                    "Allowed scopes",
                    t.input({
                        type: "text",
                        id: "oidc_scopes",
                        placeholder: "openid profile email offline_access",
                        value: () => data.scopes,
                        oninput: (e) => data.scopes = e.target.value,
                    }),
                    "Space separated. Empty means openid profile email offline_access.",
                ),
                isNew
                    ? toggleField("public", "Public client (no secret)", "public", "Single-page and native apps. PKCE is always required.")
                    : null,
                toggleField("firstParty", "First party", "firstParty", "Skips the consent screen. Only for applications you run."),
                toggleField("requirePkce", "Require PKCE", "requirePkce", "Always on for public clients.", false),
                toggleField(
                    "requireFreshSignIn",
                    "Always require a new sign-in",
                    "requireFreshSignIn",
                    "For shared devices. The app never continues with an account that is already signed in to this browser, and providers are asked for a new sign-in, whatever the app's request says.",
                ),
                toggleField(
                    "allowDeviceFlow",
                    "Allow the device flow",
                    "allowDeviceFlow",
                    "Lets a CLI, TV or kiosk sign in with a short code entered on another device (RFC 8628). The person always approves on the verification page.",
                ),
                field(
                    "accessTokenType",
                    "Access tokens",
                    t.select(
                        {
                            id: "oidc_accessTokenType",
                            value: () => data.accessTokenType,
                            onchange: (e) => data.accessTokenType = e.target.value,
                        },
                        t.option({ value: "jwt" }, "JWT (5 minutes)"),
                        t.option({ value: "opaque" }, "Opaque (use introspection)"),
                    ),
                ),
                field(
                    "signingAlg",
                    "Token signing algorithm",
                    t.select(
                        {
                            id: "oidc_signingAlg",
                            value: () => data.signingAlg,
                            onchange: (e) => data.signingAlg = e.target.value,
                        },
                        t.option({ value: "RS256" }, "RS256 (default)"),
                        t.option({ value: "ES256" }, "ES256"),
                    ),
                ),
                field(
                    "idTokenSeconds",
                    "ID token lifetime (seconds)",
                    t.input({
                        type: "number",
                        id: "oidc_idTokenSeconds",
                        min: 0,
                        max: 3600,
                        step: 1,
                        placeholder: "3600",
                        value: () => data.idTokenSeconds,
                        oninput: (e) => data.idTokenSeconds = e.target.value,
                    }),
                    "Empty uses the default of one hour. Shorter only, up to 3600.",
                ),
                field(
                    "refreshGraceSeconds",
                    "Refresh retry grace (seconds)",
                    t.input({
                        type: "number",
                        id: "oidc_refreshGraceSeconds",
                        min: 0,
                        max: 120,
                        step: 1,
                        placeholder: "10",
                        value: () => data.refreshGraceSeconds,
                        oninput: (e) => data.refreshGraceSeconds = e.target.value,
                    }),
                    "How long a client may retry a refresh whose response was lost. Empty uses 10. Up to 120; widen only for a slow network path.",
                ),
                field(
                    "logoUri",
                    "Logo URL",
                    t.input({
                        type: "url",
                        id: "oidc_logoUri",
                        placeholder: "https://app.example.com/logo.svg",
                        value: () => data.logoUri,
                        oninput: (e) => data.logoUri = e.target.value,
                    }),
                    "Shown on the sign-in pages next to the Claviger mark. https only; an image (SVG, PNG).",
                ),
                field(
                    "accentColor",
                    "Accent color",
                    t.input({
                        type: "text",
                        id: "oidc_accentColor",
                        maxLength: 7,
                        pattern: "#[0-9a-fA-F]{6}",
                        placeholder: "#FFB627",
                        value: () => data.accentColor,
                        oninput: (e) => data.accentColor = e.target.value,
                    }),
                    "Buttons and links on the sign-in pages, as #rrggbb. Empty keeps the Claviger color.",
                ),
                isNew
                    ? field(
                        "clientId",
                        "Client ID (optional)",
                        t.input({
                            type: "text",
                            id: "oidc_clientId",
                            placeholder: "generated",
                            value: () => data.clientId,
                            oninput: (e) => data.clientId = e.target.value,
                        }),
                    )
                    : null,
            );
        }),
        t.footer(
            { className: "modal-footer" },
            t.button(
                { type: "button", className: "btn transparent", onclick: () => app.modals.close() },
                t.span({ className: "txt" }, () => data.secret ? "Done" : "Cancel"),
            ),
            t.button(
                {
                    type: "submit",
                    hidden: () => !!data.secret,
                    className: () => `btn expanded ${data.isSaving ? "loading" : ""}`,
                    disabled: () => data.isSaving,
                    onclick: () => document.getElementById(formId)?.requestSubmit(),
                },
                t.span({ className: "txt" }, isNew ? "Create" : "Save"),
            ),
        ),
    );
}

function oidcSecretModal(clientId, secret) {
    return t.div(
        {
            pbEvent: "oidcClientSecretModal",
            className: "modal oidc-modal",
            onafterclose: (el) => el?.remove(),
        },
        t.header({ className: "modal-header" }, t.h5(null, "New client secret")),
        t.div(
            { className: "modal-content" },
            t.div(
                { className: "alert warning m-b-10" },
                "Copy it now; it is shown only once. The previous secret no longer works.",
            ),
            t.div(
                { className: "field" },
                t.input({ type: "text", id: "oidc_rotated_id", readOnly: true, value: clientId }),
                t.label({ htmlFor: "oidc_rotated_id" }, "Client ID"),
                t.div({ className: "field-addon" }, app.components.copyButton(clientId)),
            ),
            t.div(
                { className: "field" },
                t.input({ type: "text", id: "oidc_rotated_secret", readOnly: true, value: secret }),
                t.label({ htmlFor: "oidc_rotated_secret" }, "Client secret"),
                t.div({ className: "field-addon" }, app.components.copyButton(secret)),
            ),
        ),
        t.footer(
            { className: "modal-footer" },
            t.button(
                { type: "button", className: "btn", onclick: () => app.modals.close() },
                t.span({ className: "txt" }, "Done"),
            ),
        ),
    );
}
