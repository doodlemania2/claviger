// Fork-local (Claviger #92): the service provider certificates of a SAML connection and their rotation.
// Only certificates reach the browser; the private keys never leave the server.

const STATE_HELP = {
    active: "in use",
    next: "published, not in use yet",
    previous: "still decrypts, and you can go back to it",
};

// what can be done next: rotate, then activate, then retire (or go back)
function nextStep(keys) {
    if (!keys.length) {
        return { action: "create", label: "Create keys", hint: "Makes the signing and the encryption key of this connection." };
    }
    if (keys.some((k) => k.state == "next")) {
        return {
            action: "activate",
            label: "Use the new key",
            hint: "Do this after the identity provider has the new certificate. Requests are then signed with the new key.",
        };
    }
    if (keys.some((k) => k.state == "previous")) {
        return {
            action: "retire",
            label: "Delete the old key",
            hint: "Do this when people can sign in with the new certificate and the identity provider encrypts to it. There is no way back after it.",
        };
    }
    return {
        action: "rotate",
        label: "Start a rotation",
        hint: "Publishes a new certificate next to the current one. Nothing else changes until you use it.",
    };
}

export function openSsoKeysModal(org, conn) {
    const url = `/api/orgs/${org.id}/sso/connections/${conn.id}/saml/keys`;
    const metadata = `${app.pb.baseURL.replace(/\/$/, "")}/api/sso/${conn.id}/saml/metadata`;
    const data = store({ keys: null, error: "", isSaving: false });

    async function run(action) {
        data.isSaving = true;
        data.error = "";
        try {
            const res = await app.pb.send(url, action ? { method: "POST", body: { action } } : { requestKey: null });
            data.keys = res.items;
        } catch (err) {
            data.error = err?.response?.message || "Request failed.";
        }
        data.isSaving = false;
    }

    const cert = (label, c) =>
        t.div(
            { className: "m-b-10" },
            t.div(
                { className: "inline-flex gap-xs" },
                t.span({ className: "txt-bold" }, label),
                t.span({ className: "txt-hint txt-sm" }, "until " + String(c.notAfter).slice(0, 10)),
                app.components.copyButton(c.certificate),
            ),
            t.div({ className: "txt-hint txt-sm txt-break" }, "SHA-256 " + c.fingerprint),
        );

    const modal = t.div(
        { pbEvent: "ssoKeysModal", className: "modal sso-modal sso-keys-modal", onafterclose: (el) => el?.remove() },
        t.header({ className: "modal-header" }, t.h5(null, `Certificates of ${conn.name}`)),
        t.div(
            { className: "modal-content" },
            t.div(
                { className: "field-help m-b-10" },
                "Metadata for the identity provider: ",
                t.code({ className: "txt-break" }, metadata),
                app.components.copyButton(metadata),
            ),
            () => data.error ? t.div({ className: "alert danger m-b-10" }, data.error) : null,
            () => {
                if (!data.keys) {
                    return data.error ? null : t.div({ className: "txt-hint" }, "Loading...");
                }
                if (!data.keys.length) {
                    return t.div({ className: "txt-hint" }, "This connection has no keys.");
                }
                return t.div(
                    null,
                    data.keys.map((k) =>
                        t.div(
                            { className: "m-b-20", "html-data-sso-key": k.state },
                            t.div(
                                { className: "m-b-10" },
                                t.span({ className: `label sm ${k.state == "active" ? "success" : "warning"}` }, k.state),
                                " ",
                                t.span({ className: "txt-hint" }, STATE_HELP[k.state] || ""),
                            ),
                            cert("Signing certificate", k.signing),
                            cert("Encryption certificate", k.encryption),
                        )
                    ),
                );
            },
            () => data.keys ? t.div({ className: "field-help" }, nextStep(data.keys).hint) : null,
        ),
        t.footer(
            { className: "modal-footer" },
            t.button({ type: "button", className: "btn transparent", onclick: () => app.modals.close() }, t.span({ className: "txt" }, "Close")),
            () => data.keys?.some((k) => k.state == "previous")
                ? t.button(
                    {
                        type: "button",
                        id: "sso_keys_back",
                        className: "btn secondary",
                        disabled: () => data.isSaving,
                        onclick: () => run("reactivate"),
                    },
                    t.span({ className: "txt" }, "Go back to the old key"),
                )
                : null,
            () => data.keys
                ? t.button(
                    {
                        type: "button",
                        id: "sso_keys_step",
                        className: () => `btn expanded ${data.isSaving ? "loading" : ""}`,
                        disabled: () => data.isSaving,
                        onclick: () => run(nextStep(data.keys).action),
                    },
                    t.span({ className: "txt" }, nextStep(data.keys).label),
                )
                : null,
        ),
    );

    document.body.appendChild(modal);
    app.modals.open(modal);
    run();
}
