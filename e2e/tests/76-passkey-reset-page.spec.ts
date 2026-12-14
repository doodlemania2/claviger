import { test, expect, state, api, watch } from "../fixtures";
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

    const mail = await smtp.waitFor((m) => m.to.some((t) => t.includes(USER.email)));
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
    await expect(page.getByRole("link", { name: "Go to the sign-in page" })).toHaveAttribute("href", "/passkeys");

    const { credentials } = await cdp.send("WebAuthn.getCredentials", { authenticatorId });
    expect(credentials).toHaveLength(1);
    await expect
        .poll(async () => (await api("GET", "/api/collections/_webauthnCredentials/records?filter=" + encodeURIComponent('name = "E2E laptop"'))).items.length)
        .toBe(1);

    // the link works once: the token is spent
    await page.goto(path);
    await page.getByRole("button", { name: "Register new passkey" }).click();
    await expect(page.locator("#status")).toBeVisible();
    await expect(page.locator("#status")).not.toContainText("Your new passkey is registered");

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
