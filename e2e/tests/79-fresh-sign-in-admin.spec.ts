import { test, expect, api } from "../fixtures";

// The switches of a demanded new sign-in: on the client, and on a provider.
test("Admin: a client that always requires a new sign-in", async ({ admin }) => {
    const { id } = await api("POST", "/api/oidc/clients", { name: "E2E shared tablet", authCollection: "users", public: true, redirectUris: ["https://app.example.net/cb"] });
    const row = admin.getByRole("row", { name: /E2E shared tablet/ });
    const stored = async () => (await api("GET", `/api/collections/_oauthClients/records/${id}`)).requireFreshSignIn;

    expect(await stored()).toBe(false);

    await admin.goto("/_/#/oidc");
    await row.getByRole("button", { name: "Edit" }).click();
    await admin.getByLabel("Always require a new sign-in", { exact: true }).click({ force: true });
    await admin.getByRole("button", { name: "Save", exact: true }).click();
    await expect(row).toContainText("always new sign-in");
    expect(await stored()).toBe(true);

    await api("DELETE", `/api/collections/_oauthClients/records/${id}`);
});

test("Admin: a provider whose sign-ins must be proven new", async ({ admin }) => {
    await admin.goto("/_/#/collections");
    await admin.waitForFunction(() => (window as any).app?.store?.oauth2Providers?.length > 0);

    // the switch keeps the other options of the provider, and says what the provider has to send
    const set = async (name: string, config: object) => {
        await admin.evaluate(
            ([name, config]) => {
                const w = window as any;
                w.saved = null;
                w.app.modals.openProviderSettings({ name, clientId: "a", clientSecret: "b", ...(config as object) }, {
                    namePrefix: "oauth2.providers.0",
                    onsubmit: (_: unknown, c: unknown) => (w.saved = c),
                });
            },
            [name, config] as const,
        );
        const modal = admin.locator(".provider-settings-modal");
        await modal.getByLabel("Refuse a sign-in that is not proven new").click({ force: true });
        const text = await modal.innerText();
        await modal.getByRole("button", { name: "Set provider config" }).click();
        await expect(modal).toHaveCount(0);

        return { text, extra: await admin.evaluate(() => (window as any).saved.extra) };
    };

    const urls = { authURL: "https://idp.example.org/a", tokenURL: "https://idp.example.org/t" };

    const microsoft = await set("microsoft", { ...urls, extra: { idTokenEmailClaim: "email" } });
    expect(microsoft.extra).toEqual({ idTokenEmailClaim: "email", requireAuthTime: true });
    expect(microsoft.text).toContain("auth_time optional claim");

    const oidc = await set("oidc", { ...urls, displayName: "IdP", pkce: true, userInfoURL: "https://idp.example.org/u" });
    expect(oidc.extra).toEqual({ requireAuthTime: true });

    // opening it again keeps the switch on, though the user info comes from the URL
    const off = await set("oidc", { ...urls, displayName: "IdP", pkce: true, userInfoURL: "https://idp.example.org/u", extra: { requireAuthTime: true } });
    expect(off.extra).toEqual({ requireAuthTime: false });
});
