import { test, expect, state, api, watch } from "../fixtures";
import { authorizeUrl, pkce } from "../oidc";
import { startSmtp } from "../smtp";
import type { Page, Route } from "@playwright/test";

// A passkey can be bound to another domain than the one that serves the pages (a collection RP ID,
// reached through Related Origin Requests). Firefox cannot do that and refuses the ceremony with a
// SecurityError. The hosted pages must say so plainly and keep the other ways in usable.
// Chromium stands in for it here: the browser calls are replaced by the refusal Firefox gives.

const RP_ID = "fedhome.app";
const REFUSAL = "The relying party ID is not a registrable domain suffix of, nor equal to the current domain.";
let smtp: Awaited<ReturnType<typeof startSmtp>>;

test.describe.configure({ mode: "serial" });

test.beforeAll(async () => {
    smtp = await startSmtp(12529);
    await api("PATCH", "/api/settings", { smtp: { enabled: true, host: "127.0.0.1", port: 12529, tls: false } });
});

test.afterAll(async () => {
    await api("PATCH", "/api/settings", { smtp: { enabled: false } });
    await smtp.close();
});

/** Every create() and get() ends the way Firefox ends a passkey for a domain it cannot reach. */
async function refuseCeremonies(page: Page) {
    await page.addInitScript((message) => {
        const refuse = () => Promise.reject(new DOMException(message, "SecurityError"));
        navigator.credentials.create = refuse;
        navigator.credentials.get = refuse;
    }, REFUSAL);
}

/** The server in this run has no RP ID configured: answer a begin as if the collection had one. */
async function withRpId(page: Page, urlPart: RegExp, patch: (body: any) => void) {
    await page.route(urlPart, async (route: Route) => {
        const res = await route.fetch();
        const body = await res.json();
        patch(body);
        await route.fulfill({ response: res, json: body });
    });
}

/** A sign-in begin for a collection whose RP ID is another domain (no account needs a passkey for it). */
async function stubLoginBegin(page: Page) {
    await page.route(/\/auth-with-webauthn\/login-begin$/, (route) =>
        route.fulfill({ json: { sessionToken: "stub", options: { publicKey: { challenge: "AAAA", rpId: RP_ID, timeout: 60000, userVerification: "preferred" } } } }),
    );
}

const unwrap = (body: any) => {
    const o = body.options || body.publicKey || body;
    return o.publicKey || o;
};

test("Passkeys page: a refused domain says so and the password form is open and focused", async ({ page, problems }) => {
    const { user } = state();
    watch(page, problems);
    await refuseCeremonies(page);
    await stubLoginBegin(page);

    await page.goto("/passkeys");
    await page.locator("#identity").fill(user.email);
    await page.locator("#btnLogin").click();

    await expect(page.locator("#loginMsg")).toContainText(`This browser cannot use passkeys for ${RP_ID} yet. Use Chrome, Edge or Safari, or sign in another way.`);
    await expect(page.locator("#loginMsg")).not.toContainText("—");
    await expect(page.locator("#pwForm")).toBeVisible();
    await expect(page.locator("#pwEmail")).toBeFocused();

    // the other way in works
    await page.locator("#pwEmail").fill(user.email);
    await page.locator("#pwPass").fill(user.password);
    await page.locator("#btnPwLogin").click();
    await expect(page.locator("#me")).toContainText(user.email);
});

test("Passkeys page: a cancelled prompt keeps the old message", async ({ page, problems }) => {
    const { user } = state();
    watch(page, problems);
    await page.addInitScript(() => {
        navigator.credentials.get = () => Promise.reject(new DOMException("cancelled", "NotAllowedError"));
    });
    await page.goto("/passkeys");
    await page.locator("#identity").fill(user.email);
    await page.locator("#btnLogin").click();
    await expect(page.locator("#loginMsg")).not.toContainText("cannot use passkeys for");
    await expect(page.locator("#loginMsg .msg.err")).toBeVisible();
});

test("OIDC login: a refused domain falls through to the password form", async ({ page, problems }) => {
    const { base, user } = state();
    watch(page, problems);
    await refuseCeremonies(page);
    await stubLoginBegin(page);

    const client = await api("POST", "/api/oidc/clients", {
        name: "E2E unsupported domain app",
        authCollection: "users",
        redirectUris: ["http://localhost:19003/callback"],
        firstParty: true,
    });
    const { challenge } = pkce();
    await page.goto(
        authorizeUrl(base, {
            client_id: client.clientId,
            redirect_uri: "http://localhost:19003/callback",
            response_type: "code",
            scope: "openid",
            state: "ud-1",
            code_challenge: challenge,
            code_challenge_method: "S256",
        }),
    );
    await expect(page).toHaveURL(/\/oidc\/login/);
    await page.getByLabel("Email or username").fill(user.email);
    await page.getByRole("button", { name: "Sign in with a passkey" }).click();

    await expect(page.locator("#status")).toContainText(`This browser cannot use passkeys for ${RP_ID} yet.`);
    await expect(page.locator("#pw")).toBeVisible();
    await expect(page.locator("#pw input[name=password]")).toBeFocused();
});

test("Passkey reset page: a refused domain offers the link for another browser", async ({ browser, problems }) => {
    const { base, user } = state();
    const ctx = await browser.newContext({ baseURL: base, permissions: ["clipboard-read", "clipboard-write"] });
    const page = await ctx.newPage();
    watch(page, problems);
    await refuseCeremonies(page);
    await withRpId(page, /\/confirm-passkey-reset\/begin$/, (body) => {
        const o = unwrap(body);
        o.rp = Object.assign({}, o.rp, { id: RP_ID });
    });

    const res = await fetch(base + "/api/collections/users/request-passkey-reset", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: user.email }),
    });
    expect(res.status).toBe(204);
    const mail = await smtp.waitFor((m) => m.to.some((t) => t.includes(user.email)) && /confirm-passkey-reset\//.test(m.text));
    const path = mail.text.match(/\/auth\/confirm-passkey-reset\/[A-Za-z0-9._-]+/)?.[0] ?? "";
    expect(path).not.toBe("");

    await page.goto(path);
    await page.getByRole("button", { name: "Register new passkey" }).click();

    await expect(page.locator("#status")).toContainText(`This browser cannot use passkeys for ${RP_ID} yet.`);
    await expect(page.locator("#otherBrowser")).toBeVisible();
    await expect(page.locator("#otherBrowser")).toContainText("Open this link in Chrome, Edge or Safari");
    await expect(page.locator("#otherBrowser")).toContainText("password or an email code keeps working");

    await page.getByRole("button", { name: "Copy link" }).click();
    await expect(page.locator("#copied")).toHaveText("Link copied.");
    expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(new URL(path, base).toString());
    await ctx.close();
});

test("Recovery page: a refused domain after the code is spent offers the hosted reset link", async ({ browser, problems }) => {
    const { base } = state();
    const ctx = await browser.newContext({ baseURL: base, permissions: ["clipboard-read", "clipboard-write"] });
    const page = await ctx.newPage();
    watch(page, problems);
    await refuseCeremonies(page);
    // the redeem and the begin are stubbed: no staff or org is needed to reach the refused ceremony
    await page.route(/\/api\/recovery\/redeem$/, (route) => route.fulfill({ json: { token: "e30.e30.sig-1", collection: "users" } }));
    await page.route(/\/confirm-passkey-reset\/begin$/, (route) =>
        route.fulfill({ json: { sessionToken: "stub", options: { publicKey: { challenge: "AAAA", rp: { id: RP_ID, name: "x" }, user: { id: "AAAA", name: "a", displayName: "a" }, pubKeyCredParams: [{ type: "public-key", alg: -7 }] } } } }),
    );

    await page.goto("/recovery");
    await page.locator("#code").fill("ABCD-EFGH");
    await page.getByRole("button", { name: "Continue" }).click();
    await page.locator("#enrollBtn").click();

    await expect(page.locator("#rstatus")).toContainText(`This browser cannot use passkeys for ${RP_ID} yet.`);
    await expect(page.locator("#otherBrowser")).toBeVisible();
    const link = new URL("/auth/confirm-passkey-reset/e30.e30.sig-1", base).toString();
    await expect(page.locator("#otherLink")).toHaveValue(link);

    await page.getByRole("button", { name: "Copy link" }).click();
    await expect(page.locator("#copied")).toHaveText("Link copied.");
    expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(link);
    await ctx.close();
});
