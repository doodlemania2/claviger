import { test, expect, state, api, watch } from "../fixtures";
import { authorizeUrl, pkce } from "../oidc";
import { startSmtp } from "../smtp";
import { createServer, type Server } from "node:http";
import type { Page } from "@playwright/test";

// The hosted sign-in of a collection that does not create accounts (createRule
// null), like an app whose accounts are made by its own backend:
// - an Apple/Microsoft identity that matches no account is connected after a
//   password sign-in (Hide My Email, another address)
// - forgot password by username, and the public reset page behind the email link
// - the public verification page behind the email link

test.describe.configure({ mode: "serial" });

const REDIRECT = "http://localhost:19003/callback";
const PROVIDER = "http://127.0.0.1:19004";
const COL = "e2e_family";
const PARENT = { username: "parent1", email: "parent@example.com", password: "parent-pass-123" };

let rp: Server;
let idp: Server;
let smtp: Awaited<ReturnType<typeof startSmtp>>;
let clientId = "";
let parentId = "";

test.beforeAll(async () => {
    rp = createServer((_req, res) => res.writeHead(200, { "Content-Type": "text/plain" }).end("relying party"));
    await new Promise<void>((ok) => rp.listen(19003, "127.0.0.1", ok));

    // an identity whose address matches no account (like Apple's Hide My Email)
    idp = createServer((req, res) => {
        const url = new URL(req.url ?? "/", PROVIDER);
        if (url.pathname === "/authorize") {
            const to = new URL(url.searchParams.get("redirect_uri")!);
            to.searchParams.set("code", "mock-code");
            to.searchParams.set("state", url.searchParams.get("state")!);
            return res.writeHead(302, { Location: to.toString() }).end();
        }
        if (url.pathname === "/token") {
            return res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify({ access_token: "mock-token", token_type: "Bearer", expires_in: 3600 }));
        }
        if (url.pathname === "/userinfo") {
            return res
                .writeHead(200, { "Content-Type": "application/json" })
                .end(JSON.stringify({ sub: "relay-subject-1", email: "x7k2@privaterelay.example.com", email_verified: true, name: "Relay Person" }));
        }
        res.writeHead(404).end();
    });
    await new Promise<void>((ok) => idp.listen(19004, "127.0.0.1", ok));

    smtp = await startSmtp(12526);
    await api("PATCH", "/api/settings", { smtp: { enabled: true, host: "127.0.0.1", port: 12526, tls: false } });

    await api("POST", "/api/collections", {
        name: COL,
        type: "auth",
        createRule: null,
        fields: [{ name: "username", type: "text", max: 50 }],
        indexes: [`CREATE UNIQUE INDEX idx_${COL}_username ON ${COL} (username COLLATE NOCASE) WHERE username != ''`],
        passwordAuth: { enabled: true, identityFields: ["email", "username"] },
        oauth2: {
            enabled: true,
            providers: [
                {
                    name: "oidc",
                    displayName: "Mock Apple",
                    clientId: "mock-client",
                    clientSecret: "mock-secret",
                    authURL: `${PROVIDER}/authorize`,
                    tokenURL: `${PROVIDER}/token`,
                    userInfoURL: `${PROVIDER}/userinfo`,
                    pkce: true,
                },
            ],
        },
    });

    const parent = await api("POST", `/api/collections/${COL}/records`, {
        username: PARENT.username,
        email: PARENT.email,
        password: PARENT.password,
        passwordConfirm: PARENT.password,
        verified: true,
    });
    parentId = parent.id;

    const client = await api("POST", "/api/oidc/clients", {
        name: "E2E family app",
        authCollection: COL,
        redirectUris: [REDIRECT],
        firstParty: true,
    });
    clientId = client.clientId;
});

test.afterAll(async () => {
    await api("PATCH", "/api/settings", { smtp: { enabled: false } });
    await smtp.close();
    await new Promise((ok) => rp.close(ok));
    await new Promise((ok) => idp.close(ok));
});

async function openSignIn(page: Page, st: string) {
    const { base } = state();
    const k = pkce();
    await page.goto(
        authorizeUrl(base, { client_id: clientId, redirect_uri: REDIRECT, response_type: "code", scope: "openid profile", state: st, code_challenge: k.challenge, code_challenge_method: "S256" }),
    );
    await expect(page).toHaveURL(/\/oidc\/login\?authRequestID=/);
}

test("hosted sign-in: an identity with no account is connected after a password sign-in", async ({ browser, problems }) => {
    const { base } = state();
    const ctx = await browser.newContext({ baseURL: base });
    const page = await ctx.newPage();
    watch(page, problems);
    problems.ignore(/403 \(Forbidden\) @ .*\/auth-with-oauth2/); // the expected "no account" answer

    await openSignIn(page, "st-link");
    await page.getByRole("button", { name: "Continue with Mock Apple" }).click();

    // not "Only superusers can perform this action": a way forward
    await expect(page.locator("#status")).toContainText("No account uses this Mock Apple sign-in yet");

    const form = page.locator("form#pw");
    await form.getByLabel("Email or username").fill(PARENT.username);
    await form.getByLabel("Password").fill(PARENT.password);
    await form.getByRole("button", { name: "Sign in", exact: true }).click();

    // the offer to connect, then the provider runs again and links the identity
    await expect(page.locator("#linkAsk")).toContainText("Connect Mock Apple to this account");
    await page.getByRole("button", { name: "Connect Mock Apple" }).click();
    await page.waitForURL(/localhost:19003\/callback/, { timeout: 30_000 });
    expect(new URL(page.url()).searchParams.get("state")).toBe("st-link");
    await ctx.close();

    const links = await api("GET", `/api/collections/_externalAuths/records?filter=${encodeURIComponent(`recordRef='${parentId}' && provider='oidc'`)}`);
    expect(links.totalItems).toBe(1);
    expect(links.items[0].providerId).toBe("relay-subject-1");

    // from now on the button alone signs in
    const ctx2 = await browser.newContext({ baseURL: base });
    const p2 = await ctx2.newPage();
    watch(p2, problems);
    await openSignIn(p2, "st-linked");
    await p2.getByRole("button", { name: "Continue with Mock Apple" }).click();
    await p2.waitForURL(/localhost:19003\/callback/, { timeout: 30_000 });
    expect(new URL(p2.url()).searchParams.get("state")).toBe("st-linked");
    await ctx2.close();
});

test("hosted sign-in: not now skips the connection", async ({ browser, problems }) => {
    // a second identity-less provider subject would be needed to repeat the flow;
    // the skip path only has to finish the sign-in without linking anything new
    await api("DELETE", `/api/collections/_externalAuths/records/${(await api("GET", `/api/collections/_externalAuths/records?filter=${encodeURIComponent(`recordRef='${parentId}'`)}`)).items[0].id}`);

    const { base } = state();
    const ctx = await browser.newContext({ baseURL: base });
    const page = await ctx.newPage();
    watch(page, problems);
    problems.ignore(/403 \(Forbidden\) @ .*\/auth-with-oauth2/);

    await openSignIn(page, "st-skip");
    await page.getByRole("button", { name: "Continue with Mock Apple" }).click();
    await expect(page.locator("#status")).toContainText("No account uses this Mock Apple sign-in yet");
    const form = page.locator("form#pw");
    await form.getByLabel("Email or username").fill(PARENT.username);
    await form.getByLabel("Password").fill(PARENT.password);
    await form.getByRole("button", { name: "Sign in", exact: true }).click();
    await page.getByRole("button", { name: "Not now" }).click();
    await page.waitForURL(/localhost:19003\/callback/, { timeout: 30_000 });
    await ctx.close();

    const links = await api("GET", `/api/collections/_externalAuths/records?filter=${encodeURIComponent(`recordRef='${parentId}'`)}`);
    expect(links.totalItems).toBe(0);
});

test("forgot password by username, and the hosted reset page", async ({ browser, problems }) => {
    const { base } = state();
    const ctx = await browser.newContext({ baseURL: base });
    const page = await ctx.newPage();
    watch(page, problems);

    await openSignIn(page, "st-forgot");
    await page.getByRole("button", { name: "Forgot your password?" }).click();
    const forgot = page.locator("form#forgot");
    await forgot.getByLabel("Your username or email address").fill(PARENT.username);
    await forgot.getByRole("button", { name: "Send the reset link" }).click();
    await expect(page.locator("#status")).toContainText("If that account has an email address");

    const mail = await smtp.waitFor((m) => m.to.some((t) => t.includes(PARENT.email)));
    const path = mail.text.match(/\/auth\/confirm-password-reset\/[A-Za-z0-9._-]+/)?.[0] ?? "";
    expect(path).not.toBe("");
    expect(mail.text).not.toContain("/_/#/auth/confirm-password-reset");

    // back to the sign-in form
    await page.getByRole("button", { name: "Back to sign in" }).click();
    await expect(page.locator("form#pw")).toBeVisible();

    const reset = await ctx.newPage();
    watch(reset, problems);
    await reset.goto(path);
    await reset.getByLabel("New password", { exact: true }).fill("new-pass-456789");
    await reset.getByLabel("Confirm the new password").fill("new-pass-456789");
    await reset.getByRole("button", { name: "Save the new password" }).click();
    await expect(reset.locator("#status")).toContainText("Your password has been changed");

    const res = await fetch(`${base}/api/collections/${COL}/auth-with-password`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ identity: PARENT.username, password: "new-pass-456789" }),
    });
    expect(res.status).toBe(200);

    // an unknown name gets the same answer
    await page.getByRole("button", { name: "Forgot your password?" }).click();
    await forgot.getByLabel("Your username or email address").fill("nobody-here");
    await forgot.getByRole("button", { name: "Send the reset link" }).click();
    await expect(page.locator("#status")).toContainText("If that account has an email address");

    // a used or wrong link says so (with a 400)
    problems.ignore(/400 \(Bad Request\) @ .*\/auth\/confirm-password-reset\/not-a-token/);
    await reset.goto("/auth/confirm-password-reset/not-a-token");
    await expect(reset.locator("main")).toContainText("invalid or has expired");

    await ctx.close();
});

test("the hosted verification page", async ({ browser, problems }) => {
    const { base } = state();
    const rec = await api("POST", `/api/collections/${COL}/records`, {
        username: "newparent",
        email: "newparent@example.com",
        password: "newparent-pass-1",
        passwordConfirm: "newparent-pass-1",
    });
    await fetch(`${base}/api/collections/${COL}/request-verification`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "newparent@example.com" }),
    });
    const mail = await smtp.waitFor((m) => m.to.some((t) => t.includes("newparent@example.com")));
    const path = mail.text.match(/\/auth\/confirm-verification\/[A-Za-z0-9._-]+/)?.[0] ?? "";
    expect(path).not.toBe("");

    const ctx = await browser.newContext({ baseURL: base });
    const page = await ctx.newPage();
    watch(page, problems);
    await page.goto(path);
    await page.getByRole("button", { name: "Verify my email address" }).click();
    await expect(page.locator("#status")).toContainText("Your email address is verified");
    await ctx.close();

    const after = await api("GET", `/api/collections/${COL}/records/${rec.id}`);
    expect(after.verified).toBe(true);
});
