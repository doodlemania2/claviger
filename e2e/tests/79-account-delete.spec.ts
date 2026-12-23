import { test, expect, state, api, watch } from "../fixtures";
import { authorizeUrl, pkce } from "../oidc";
import { startSmtp } from "../smtp";
import { createServer } from "node:http";

// The hosted page that deletes an account: the person proves it is theirs, then
// decides. The provider sign-in is covered by the Go tests with a fake Apple.

async function start() {
    const email = `delete-${Date.now()}@example.com`;
    const password = "correct horse battery";
    await api("POST", "/api/collections/users/records", { email, password, passwordConfirm: password, verified: true });
    const auth = await api("POST", "/api/collections/users/auth-with-password", { identity: email, password }, "");
    const started = await api("POST", "/api/me/erasure/hosted", {}, auth.token);
    return { email, password, ...started } as { email: string; password: string; url: string; statusToken: string };
}

const status = async (statusToken: string) => (await api("POST", "/api/account-deletion/status", { statusToken }, "")).status;

test("Account deletion page: password, then keep the account", async ({ browser, problems }) => {
    const { base } = state();
    const s = await start();
    const page = await (await browser.newContext({ baseURL: base })).newPage();
    watch(page, problems);
    problems.ignore(/status of 400.*\/account-deletion\/password/); // the wrong password below

    const url = new URL(s.url);
    await page.goto(url.pathname + url.search);
    await expect(page.getByRole("heading", { name: "Delete your account" })).toBeVisible();
    await expect(page.locator("#who")).toHaveText("d***@e***.com");
    await expect(page.locator("#passkey")).toBeHidden();
    await expect(page.locator("#delete")).toBeHidden();

    await page.getByLabel("Password").fill("wrong");
    await page.getByRole("button", { name: "Continue", exact: true }).click();
    await expect(page.getByRole("alert")).toHaveText("The password is not right.");

    await page.getByLabel("Password").fill(s.password);
    await page.getByRole("button", { name: "Continue", exact: true }).click();
    await expect(page.locator("#who")).toHaveText(s.email);
    await expect(page.locator("#plan")).toContainText("We will email you a link");
    await expect(page.getByRole("button", { name: "Delete my account" })).toBeVisible();
    expect(await status(s.statusToken)).toBe("waiting");

    await page.getByRole("button", { name: "Keep my account" }).click();
    await expect(page.getByRole("status")).toHaveText("Nothing was deleted.");
    await expect(page.locator("#app").getByRole("button")).toHaveCount(0);
    expect(await status(s.statusToken)).toBe("cancelled");
    expect(await page.evaluate(() => (window as any).__cspViolations)).toEqual([]);
    await page.context().close();
});

test("Account deletion page: a second browser is turned away", async ({ browser, problems }) => {
    const { base } = state();
    const s = await start();
    const url = new URL(s.url);
    problems.ignore(/status of 403.*\/account-deletion\/state/);

    for (const [i, want] of ["d***@e***.com", ""].entries()) {
        const page = await (await browser.newContext({ baseURL: base })).newPage();
        watch(page, problems);
        await page.goto(url.pathname + url.search);
        if (i === 0) {
            await expect(page.locator("#who")).toHaveText(want);
        } else {
            await expect(page.getByRole("alert")).toContainText("opened in another browser");
            await expect(page.getByText(s.email)).toHaveCount(0);
        }
        await page.context().close();
    }
});

test("Account deletion: a waiting period, then keep the account at the sign-in page", async ({ browser, problems }) => {
    const { base } = state();
    const redirect = "http://localhost:19003/callback";
    const rp = createServer((_req, res) => res.writeHead(200, { "Content-Type": "text/plain" }).end("relying party"));
    await new Promise<void>((ok) => rp.listen(19003, "127.0.0.1", ok));
    const before = (await api("GET", "/api/settings")).erasure;
    await api("PATCH", "/api/settings", { erasure: { collections: { users: { waitDays: 7 } } } });
    const client = await api("POST", "/api/oidc/clients", {
        name: "E2E deletion app", authCollection: "users", redirectUris: [redirect], firstParty: true,
    });

    try {
        const s = await start();
        const page = await (await browser.newContext({ baseURL: base })).newPage();
        watch(page, problems);
        problems.ignore(/status of 400.*\/auth-with-password/); // the refusals that ask first

        const url = new URL(s.url);
        await page.goto(url.pathname + url.search);
        await page.getByLabel("Password").fill(s.password);
        await page.getByRole("button", { name: "Continue", exact: true }).click();
        await expect(page.locator("#plan")).toContainText("deleted after 7 days");
        await page.getByRole("button", { name: "Delete my account" }).click();
        await expect(page.getByRole("status")).toContainText("choose to keep it");
        expect(await status(s.statusToken)).toBe("scheduled");

        await page.goto(authorizeUrl(base, {
            client_id: client.clientId, redirect_uri: redirect, response_type: "code", scope: "openid",
            state: "st-del", nonce: "nonce-del", code_challenge: pkce().challenge, code_challenge_method: "S256",
        }));

        const signIn = async () => {
            await page.locator("form#pw").getByLabel("Email or username").fill(s.email);
            await page.locator("form#pw").getByLabel("Password").fill(s.password);
            await page.getByRole("button", { name: "Sign in", exact: true }).click();
        };

        // signing in only asks; saying no changes nothing
        await signIn();
        await expect(page.locator("#linkAsk")).toContainText("due to be deleted on");
        await expect(page.locator("form#pw")).toBeHidden();
        await page.getByRole("button", { name: "Go on with the deletion" }).click();
        await expect(page.getByRole("status")).toContainText("will be deleted on");
        expect(await status(s.statusToken)).toBe("scheduled");

        await signIn();
        await page.getByRole("button", { name: "Keep my account" }).click();
        await expect(page.getByRole("status")).toHaveText("Your account is kept. Sign in again to continue.");
        expect(await status(s.statusToken)).toBe("cancelled");
        expect(await page.evaluate(() => (window as any).__cspViolations)).toEqual([]);

        await signIn();
        await page.waitForURL(redirect + "*");
        await page.context().close();
    } finally {
        await api("PATCH", "/api/settings", { erasure: { ...before, collections: null } });
        await api("DELETE", "/api/oidc/clients/" + client.id).catch(() => {});
        await new Promise((ok) => rp.close(ok));
    }
});

test("Account deletion: a code by email starts the waiting period", async ({ browser, problems }) => {
    const { base } = state();
    const smtp = await startSmtp(12531);
    const before = (await api("GET", "/api/settings")).erasure;
    const otp = (await api("GET", "/api/collections/users")).otp;
    await api("PATCH", "/api/settings", {
        smtp: { enabled: true, host: "127.0.0.1", port: 12531, tls: false },
        erasure: { collections: { users: { waitDays: 7 } } },
    });
    await api("PATCH", "/api/collections/users", { otp: { ...otp, enabled: true } });

    try {
        const s = await start();
        const page = await (await browser.newContext({ baseURL: base })).newPage();
        watch(page, problems);
        problems.ignore(/status of 400.*\/account-deletion\/code/); // the wrong code below

        const url = new URL(s.url);
        await page.goto(url.pathname + url.search);
        await expect(page.getByLabel("Code from the email")).toBeHidden();
        await page.getByRole("button", { name: "Email me a code" }).click();
        await expect(page.getByRole("status")).toContainText("We emailed you a code");

        const mail = await smtp.waitFor((m) => m.to.some((t) => t.includes(s.email)) && /<strong>\d{8}<\/strong>/.test(m.text));
        const code = /<strong>(\d{8})<\/strong>/.exec(mail.text)![1];

        const enter = async (value: string) => {
            await page.getByLabel("Code from the email").fill(value);
            await page.locator("form#code").getByRole("button", { name: "Continue" }).click();
        };
        await enter(code === "00000000" ? "11111111" : "00000000");
        await expect(page.getByRole("alert")).toContainText("The code is not right");
        await enter(code);
        await expect(page.locator("#plan")).toContainText("deleted after 7 days");
        await page.getByRole("button", { name: "Delete my account" }).click();
        await expect(page.getByRole("status")).toContainText("choose to keep it");
        expect(await status(s.statusToken)).toBe("scheduled");
        expect(await page.evaluate(() => (window as any).__cspViolations)).toEqual([]);
        await page.context().close();
    } finally {
        await api("PATCH", "/api/collections/users", { otp });
        await api("PATCH", "/api/settings", { smtp: { enabled: false }, erasure: { ...before, collections: null } });
        await smtp.close();
    }
});
