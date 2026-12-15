import { test, expect, state, api, watch, totp } from "../fixtures";
import { startSmtp } from "../smtp";
import type { BrowserContext, Page } from "@playwright/test";

// The emailed passkey reset link opens a public hosted page, never the admin UI (/_/), which an
// edge gateway guards. This spec never visits /_/ and fails if the page asks for it.

const USER = { email: "passkey-reset@example.com", password: "reset-pass-123456" };
let smtp: Awaited<ReturnType<typeof startSmtp>>;
test.describe.configure({ mode: "serial" });

test.beforeAll(async () => {
    smtp = await startSmtp(12527);
    await api("PATCH", "/api/settings", { smtp: { enabled: true, host: "127.0.0.1", port: 12527, tls: false } });
    await api("POST", "/api/collections/users/records", {
        email: USER.email,
        password: USER.password,
        passwordConfirm: USER.password,
        verified: true,
        name: "Reset Person",
    });
});

test.afterAll(async () => {
    await api("PATCH", "/api/settings", { smtp: { enabled: false } });
    await smtp.close();
});

async function addVirtualAuthenticator(ctx: BrowserContext, page: Page) {
    const cdp = await ctx.newCDPSession(page);
    await cdp.send("WebAuthn.enable");
    const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
        options: {
            protocol: "ctap2",
            transport: "internal",
            hasResidentKey: true,
            hasUserVerification: true,
            isUserVerified: true,
            automaticPresenceSimulation: true,
        },
    });
    return { cdp, authenticatorId };
}

test("Passkey reset: the emailed link opens the hosted page and registers a passkey", async ({ browser, problems }) => {
    const { base } = state();

    // ask for the reset the way the sign-in page does
    const res = await fetch(base + "/api/collections/users/request-passkey-reset", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: USER.email }),
    });
    expect(res.status).toBe(204);

    const mail = await smtp.waitFor((m) => m.to.some((t) => t.includes(USER.email)) && /confirm-passkey-reset\//.test(m.text));
    expect(mail.text).not.toContain("/_/#/");
    const path = mail.text.match(/\/auth\/confirm-passkey-reset\/[A-Za-z0-9._-]+/)?.[0] ?? "";
    expect(path).not.toBe("");

    const ctx = await browser.newContext({ baseURL: base });
    const page = await ctx.newPage();
    watch(page, problems);
    const adminRequests: string[] = [];
    page.on("request", (r) => {
        if (new URL(r.url()).pathname.startsWith("/_/")) adminRequests.push(r.url());
    });
    const { cdp, authenticatorId } = await addVirtualAuthenticator(ctx, page);

    await page.goto(path);
    await expect(page.getByRole("heading", { name: "Register a new passkey" })).toBeVisible();
    await expect(page.locator("main")).toContainText(USER.email);
    // the code field is only for accounts with an authenticator app
    await expect(page.getByLabel(/Authenticator or backup code/)).toBeHidden();

    await page.getByLabel("Passkey name (optional)").fill("E2E laptop");
    await page.getByRole("button", { name: "Register new passkey" }).click();

    await expect(page.locator("#status")).toContainText("Your new passkey is registered");
    await expect(page.getByRole("link", { name: "Go to the sign-in page" })).toHaveAttribute("href", "/passkeys?collection=users");
    // the link lands on that collection's sign-in, not a WebAuthn-disabled error
    await page.getByRole("link", { name: "Go to the sign-in page" }).click();
    await expect(page).toHaveURL(/\/passkeys\?collection=users$/);
    expect(new URL(page.url()).searchParams.get("collection")).toBe("users");
    await expect(page.locator("body")).not.toContainText("not configured to allow WebAuthn");
    await page.goBack();

    const { credentials } = await cdp.send("WebAuthn.getCredentials", { authenticatorId });
    expect(credentials).toHaveLength(1);
    await expect
        .poll(async () => (await api("GET", "/api/collections/_webauthnCredentials/records?filter=" + encodeURIComponent('name = "E2E laptop"'))).items.length)
        .toBe(1);

    // the link works once: the token is spent, so the page itself says the link is no good
    const again = await page.goto(path);
    expect(again?.status()).toBe(400);
    await expect(page.getByRole("alert")).toContainText("invalid or has expired");
    await expect(page.getByRole("button", { name: "Register new passkey" })).toHaveCount(0);

    expect(adminRequests).toEqual([]);
    await ctx.close();
});

test("Passkey reset: a bad link says so and offers no form", async ({ page }) => {
    // the 400 of the page itself is the point, so this page is not watched for console errors
    const res = await page.goto("/auth/confirm-passkey-reset/not-a-token");
    expect(res?.status()).toBe(400);
    await expect(page.getByRole("alert")).toContainText("invalid or has expired");
    await expect(page.getByRole("button", { name: "Register new passkey" })).toHaveCount(0);
});

test("Passkey reset: a cancelled prompt does not spend the authenticator code, a retry reuses the begin", async ({ browser, problems }) => {
    const { base } = state();
    const user = { email: "passkey-reset-totp@example.com", password: "reset-pass-654321" };
    await api("POST", "/api/collections/users/records", {
        email: user.email,
        password: user.password,
        passwordConfirm: user.password,
        verified: true,
    });

    // enrol an authenticator app for the account
    const auth = await (
        await fetch(base + "/api/collections/users/auth-with-password", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ identity: user.email, password: user.password }),
        })
    ).json();
    const post = async (path: string, body: unknown) => {
        const r = await fetch(base + "/api/collections/users/" + path, {
            method: "POST",
            headers: { "Content-Type": "application/json", Authorization: auth.token },
            body: JSON.stringify(body),
        });
        expect(r.status, path).toBe(200);
        return r.json();
    };
    const { secret } = await post("totp/begin", { password: user.password });
    await post("totp/confirm", { code: totp(secret) });

    const res = await fetch(base + "/api/collections/users/request-passkey-reset", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: user.email }),
    });
    expect(res.status).toBe(204);
    const mail = await smtp.waitFor((m) => m.to.some((t) => t.includes(user.email)) && /confirm-passkey-reset\//.test(m.text));
    const path = mail.text.match(/\/auth\/confirm-passkey-reset\/[A-Za-z0-9._-]+/)?.[0] ?? "";
    expect(path).not.toBe("");

    const ctx = await browser.newContext({ baseURL: base });
    const page = await ctx.newPage();
    watch(page, problems);
    // the first create() is cancelled, as when the person closes the browser's prompt
    await page.addInitScript(() => {
        const create = navigator.credentials.create.bind(navigator.credentials);
        let calls = 0;
        navigator.credentials.create = (options?: CredentialCreationOptions) => {
            if (calls++ === 0) return Promise.reject(new DOMException("cancelled", "NotAllowedError"));
            return create(options);
        };
    });
    const begins: number[] = [];
    page.on("response", (r) => {
        if (r.url().endsWith("/confirm-passkey-reset/begin")) begins.push(r.status());
    });
    const { cdp, authenticatorId } = await addVirtualAuthenticator(ctx, page);

    await page.goto(path);
    const codeField = page.getByLabel(/Authenticator or backup code/);
    await expect(codeField).toBeHidden();

    // 1: no code yet, the server asks for one and the field appears
    const button = page.getByRole("button", { name: "Register new passkey" });
    await button.click();
    await expect(codeField).toBeVisible();
    await expect(page.locator("#status")).toContainText("Enter a current code or a backup code");

    // 2: with the code, begin succeeds, the prompt is cancelled
    // the enrolment used the current time step; the next one is accepted and unspent
    await codeField.fill(totp(secret, Date.now() + 30_000));
    await button.click();
    await expect(page.locator("#status")).toContainText("The passkey was not created");
    await expect(codeField).toHaveValue("");

    // 3: the retry needs no new code and no new begin
    await button.click();
    await expect(page.locator("#status")).toContainText("Your new passkey is registered");
    expect(begins).toEqual([400, 200]);

    const { credentials } = await cdp.send("WebAuthn.getCredentials", { authenticatorId });
    expect(credentials).toHaveLength(1);
    await ctx.close();
});
