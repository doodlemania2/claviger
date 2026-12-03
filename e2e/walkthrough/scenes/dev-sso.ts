import { expect, type Browser } from "@playwright/test";
import { IDP_NAME } from "../lib/idp";
import { ensureOrg } from "../lib/parish";
import { SceneRun } from "../lib/scene";
import { api, stack } from "../lib/stack";
import { FINCH } from "../lib/story";
import { beat, ensureAdmin, open, press, typeIn } from "../lib/ui";
import type { World } from "../lib/world";

/** Off camera: the sample app's OIDC client, when the oidc scene did not make it in this process. */
async function ensureSampleClient(): Promise<void> {
    const { rig } = stack();
    if (rig.oidc.clientId) return;
    const c = await api("POST", "/api/oidc/clients", { name: "Alder Notes", authCollection: "users", redirectUris: [rig.redirectUri()], firstParty: false });
    rig.oidc.clientId = c.clientId;
    rig.oidc.clientSecret = c.clientSecret;
}

/**
 * Scene 12: enterprise single sign-on. Finch & Co, a customer of the sample app, signs its staff in with
 * its own identity provider (Lanternfield ID, invented, served by the rig). The developer adds the
 * connection, claims and proves the domain, enables it; then a Finch employee signs in with a work email.
 */
export async function ssoScene(browser: Browser, world: World, index: number): Promise<void> {
    const { rig } = stack();
    await ensureSampleClient();
    const org = await ensureOrg(FINCH.org.slug, { name: FINCH.org.name });
    // a resumed run starts the section empty again
    for (const d of (await api("GET", `/api/orgs/${org.id}/sso/domains`)).items ?? []) await api("DELETE", `/api/orgs/${org.id}/sso/domains/${d.id}`);
    for (const c of (await api("GET", `/api/orgs/${org.id}/sso/connections`)).items ?? []) await api("DELETE", `/api/orgs/${org.id}/sso/connections/${c.id}`);
    rig.idp.people = [FINCH.person];

    const scene = await SceneRun.begin(
        browser,
        world,
        index,
        "inbound-sso",
        "Enterprise single sign-on",
        "A customer's own identity provider: the connection, the domain proof, then a sign-in with a work email",
        [
            { name: "tomas", device: "desktop", label: "Tomas Alder (developer)" },
            { name: "wren", device: "desktop", label: "Wren Okafor (Finch & Co)" },
        ],
        "row",
    );
    const tomas = scene.actor("tomas");
    const wren = scene.actor("wren");
    try {
        const t = tomas.page;
        const w = wren.page;
        await open(w, `${rig.url}/`);
        await wren.say(`Wren works at Finch & Co, a customer of Alder Notes. Finch signs its staff in with its own provider, ${IDP_NAME}`, 4000);

        await ensureAdmin(t, world.admin);
        await open(t, `${world.base}/_/#/orgs?org=${org.id}`);
        await expect(t.getByRole("heading", { name: "Single sign-on" })).toBeVisible();
        await tomas.say("Tomas opens the Finch & Co organization. Its single sign-on section is empty");

        // the connection
        tomas.mark("setup-start");
        await press(t.locator("#sso_add_connection"), t, 800);
        await t.getByLabel("Start from a preset").selectOption({ label: "Other OpenID Connect provider" });
        await beat(t, 600);
        const name = t.getByLabel("Name", { exact: true });
        await name.fill("");
        await typeIn(name, IDP_NAME);
        await typeIn(t.getByLabel("Issuer"), rig.idp.issuer);
        await typeIn(t.getByLabel("Client ID"), rig.idp.client.id);
        await t.getByLabel("Client secret").fill(rig.idp.client.secret);
        await tomas.say(`Finch's IT registered Claviger at ${IDP_NAME} and sent the issuer, a client id and a secret`, 4000);
        await press(t.getByRole("button", { name: "Create", exact: true }), t, 1200);
        await expect(t.locator(".sso-modal")).toHaveCount(0);
        const conn = t.locator("tr[data-sso-connection]");
        await expect(conn).toContainText(IDP_NAME);
        await expect(conn).toContainText("disabled");
        await press(conn.getByRole("button", { name: "Test provider" }), t, 1200);
        await expect(t.getByText("discovery document is valid")).toBeVisible();
        await tomas.say("Test provider fetches the provider's discovery document and checks it. The connection starts disabled");

        // the domain claim and its proof
        await press(t.locator("#sso_add_domain"), t, 800);
        await typeIn(t.getByLabel("Domain", { exact: true }), FINCH.domain);
        await press(t.locator(".sso-modal").getByRole("button", { name: "Claim domain" }), t, 1200);
        const txt = t.locator("#sso_txt_value");
        await expect(txt).toHaveValue(/^claviger-verification=/);
        const value = await txt.inputValue();
        await tomas.say(`Claiming ${FINCH.domain} gives a TXT record. Publishing it proves Finch controls the domain`, 4000);
        await press(t.getByRole("button", { name: "Done" }), t, 800);
        const dom = t.locator("tr[data-sso-domain]");
        await expect(dom).toContainText("pending");

        await open(t, `${rig.url}/dns?name=${encodeURIComponent(FINCH.domain)}`);
        await tomas.say("Finch adds the record at its DNS host. On this demo a local DNS server stands in for it");
        await t.getByLabel("Value").fill(value);
        await beat(t, 1000);
        await press(t.getByRole("button", { name: "Add record" }), t, 1200);
        await expect(t.getByText(value)).toBeVisible();

        await ensureAdmin(t, world.admin);
        await open(t, `${world.base}/_/#/orgs?org=${org.id}`);
        await expect(dom).toContainText("pending");
        await press(dom.getByRole("button", { name: "Verify now" }), t, 1200);
        await expect(dom.locator(".label")).toHaveText("verified");
        await tomas.say("Verify now finds the record. Only a verified domain sends anyone to a provider");
        await press(conn.getByRole("button", { name: "Enable", exact: true }), t, 1200);
        await expect(conn).toContainText("enabled");
        await tomas.say(`Enabled: an address at ${FINCH.domain} now signs in through ${IDP_NAME}. Everyone else signs in as before`, 4000);
        tomas.mark("setup-done");

        // the sign-in (the short clip: clip.mjs ... inbound-sso sso-start sso-done)
        wren.mark("sso-start");
        await press(w.getByRole("link", { name: "Sign in with Claviger" }), w, 1000);
        await expect(w).toHaveURL(/\/oidc\/login/);
        await wren.say("Alder Notes sends Wren to Claviger's sign-in page. She types her work email");
        // filled, not typed: a half-typed "wren@finch.exampl" would read as an address off the example domains
        await w.getByLabel("Email or username").fill(FINCH.person.email);
        await beat(w, 900);
        await w.getByLabel("Email or username").press("Tab");
        const go = w.getByRole("button", { name: `Continue with ${IDP_NAME}` });
        await expect(go).toBeVisible();
        await wren.say(`The domain is verified, so Claviger offers ${IDP_NAME}. Nothing redirects while she types`, 4000);
        await press(go, w, 1200);
        await expect(w).toHaveURL(/\/idp\/authorize/);
        await expect(w.getByLabel("Work email")).toHaveValue(FINCH.person.email);
        await wren.say(`${IDP_NAME} is Finch's own sign-in. Claviger never sees this password`);
        await typeIn(w.getByLabel("Password"), FINCH.person.password);
        await press(w.getByRole("button", { name: "Sign in" }), w, 1500);
        await w.waitForURL((u) => u.pathname.includes("/oidc/consent") || u.origin === rig.url, { timeout: 20_000 });
        if (w.url().includes("/oidc/consent")) {
            await wren.say("Back at Claviger, signed in by her provider. Alder Notes is a third party app, so she is asked to consent");
            await press(w.getByRole("button", { name: "Allow" }), w, 1500);
        }
        await expect(w.getByText("You are signed in")).toBeVisible();
        await wren.say("Signed in to Alder Notes. Her account was created at first sign-in, with the name her provider sent", 4000);
        wren.mark("sso-done");

        // the result on the admin side
        const members = await api("GET", `/api/orgs/${org.id}/members?perPage=100`);
        expect(members.items.some((m: any) => m.email === FINCH.person.email)).toBe(true);
        await ensureAdmin(t, world.admin);
        await open(t, `${world.base}/_/#/orgs?org=${org.id}`);
        await expect(t.getByRole("row", { name: new RegExp(FINCH.person.email) })).toBeVisible();
        await beat(t, 800);
        await tomas.say("Wren is now a member of Finch & Co, added by single sign-on with the default role", 4000);
    } finally {
        await scene.end();
    }
}
