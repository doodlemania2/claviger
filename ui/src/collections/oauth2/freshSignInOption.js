window.app = window.app || {};
window.app.components = window.app.components || {};

// What an administrator has to know before turning the strict form on.
const requirements = {
    microsoft:
        "Microsoft says it only when the app registration has the auth_time optional claim (Token configuration, ID token). Without the claim this refuses every such sign-in. Until it is on, a person at a shared browser can skip the new Microsoft sign-in without Claviger noticing.",
    google:
        "Google cannot be made to ask again, and says when the person signed in only when session age claims are on for the app. A person whose Google session is older is refused until they sign out of Google.",
    oidc: "The provider has to send auth_time in the ID token. Without it this refuses every such sign-in.",
};

// The requireAuthTime switch of a provider (fork). data is the
// providerSettingsModal form store; null for a provider that never says.
window.app.components.freshSignInOption = function(providerInfo, namePrefix, data) {
    const hint = requirements[providerInfo.name.replace(/^oidc\d$/, "oidc")];
    if (!hint) {
        return null;
    }

    const id = "requireAuthTime_" + app.utils.randomString();

    return t.div(
        { pbEvent: "oauth2FreshSignInOption", className: "col-12" },
        t.div(
            { className: "field" },
            t.input({
                id,
                name: namePrefix + ".extra.requireAuthTime",
                type: "checkbox",
                className: "switch",
                checked: () => !!data.config.extra?.requireAuthTime,
                // false and not deleted: the server merges the options
                onchange: (e) => data.config.extra = { ...data.config.extra, requireAuthTime: e.target.checked },
            }),
            t.label({ htmlFor: id }, "Refuse a sign-in that is not proven new"),
        ),
        t.div(
            { className: "field-help" },
            "Only when an app asks for a new sign-in (prompt=login, max_age, or the client's own setting). ",
            hint,
        ),
    );
};
