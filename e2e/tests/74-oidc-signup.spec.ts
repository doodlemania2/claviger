import { test, expect, state, api, watch } from "../fixtures";
import { authorizeUrl, exchangeCode, pkce, verifyJwt } from "../oidc";
import { createServer, type Server } from "node:http";

// #155: "Create account" on the hosted /oidc/login page, for a collection that lets guests sign up.

const REDIRECT = "http://localhost:19001/callback";

let rp: Server;
let originalRule: string | null;

test.beforeAll(async () => {
    rp = createServer((_req, res) => res.writeHead(200, { "Content-Type": "text/plain" }).end("relying party"));
    await new Promise<void>((ok) => rp.listen(19001, "127.0.0.1", ok));
    originalRule = (await api("GET", "/api/collections/users")).createRule ?? null;
});

test.afterAll(async () => {
    await new Promise((ok) => rp.close(ok));
    await api("PATCH", "/api/collections/users", { createRule: originalRule });
});

function authorize(clientId: string, challenge: string) {
    return authorizeUrl(state().base, {
        client_id: clientId,
        redirect_uri: REDIRECT,
        response_type: "code",
        scope: "openid profile email",
        state: "st-signup",
        nonce: "nonce-signup",
        code_challenge: challenge,
        code_challenge_method: "S256",
    });
}

test("OIDC login page: Create account only where guests may sign up, and it continues the request", async ({ browser, problems }) => {
    const { base, user } = state();
    const client = await api("POST", "/api/oidc/clients", { name: "E2E sign-up app", authCollection: "users", redirectUris: [REDIRECT], firstParty: true });

    // a 400 from the records API is the expected answer to a refused sign-up
    problems.ignore(/status of 400/);

    // superusers only: no link
    await api("PATCH", "/api/collections/users", { createRule: null });
    const closed = await (await browser.newContext({ baseURL: base })).newPage();
    watch(closed, problems);
    await closed.goto(authorize(client.clientId, pkce().challenge));
    await expect(closed.getByLabel("Email or username")).toBeVisible();
    await expect(closed.getByRole("button", { name: "Create account" })).toHaveCount(0);

    // open sign-up: the link is there
    await api("PATCH", "/api/collections/users", { createRule: "" });
    const ctx = await browser.newContext({ baseURL: base });
    const page = await ctx.newPage();
    watch(page, problems);
    const k = pkce();
    await page.goto(authorize(client.clientId, k.challenge));
    await page.getByRole("button", { name: "Create account" }).click();
    await expect(page.getByLabel("Email or username")).toBeHidden();

    // the collection's password rule, from the server. The form's own minlength would stop a short password in
    // the browser first (checked below), so switch native validation off to reach the server's answer.
    await expect(page.locator("form#signup input[name=password]")).toHaveAttribute("minlength", "8");
    await page.locator("form#signup").evaluate((f: HTMLFormElement) => (f.noValidate = true));
    const email = `signup-${Date.now()}@example.com`;
    await page.getByLabel("Your email address").fill(email);
    await page.locator("form#signup").getByLabel("Password", { exact: true }).fill("short");
    await page.getByLabel("Type the password again").fill("short");
    await page.getByRole("button", { name: "Create account", exact: true }).click();
    await expect(page.getByRole("alert")).toContainText(/password/i);

    // an address that has an account gets the generic answer, not "already taken"
    await page.getByLabel("Your email address").fill(user.email);
    await page.locator("form#signup").getByLabel("Password", { exact: true }).fill("a-fine-password-1");
    await page.getByLabel("Type the password again").fill("a-fine-password-1");
    await page.getByRole("button", { name: "Create account", exact: true }).click();
    await expect(page.getByRole("alert")).toContainText("We could not create an account with those details");
    await expect(page.getByRole("alert")).not.toContainText(/taken|already exists|unique/i);

    // a new address: the account is created and the same authorize request finishes
    await page.getByLabel("Your email address").fill(email);
    await page.getByLabel("Your name").fill("Sign Up Person");
    await page.getByRole("button", { name: "Create account", exact: true }).click();
    await page.waitForURL(/localhost:19001\/callback\?/);

    const back = new URL(page.url());
    expect(back.searchParams.get("state")).toBe("st-signup");
    const tokens = await exchangeCode(base, {
        clientId: client.clientId,
        clientSecret: client.clientSecret,
        code: back.searchParams.get("code")!,
        redirectUri: REDIRECT,
        verifier: k.verifier,
    });
    expect(tokens.status).toBe(200);
    const claims = await verifyJwt(base, tokens.body.id_token);
    expect(claims.email).toBe(email);
    expect(claims.email_verified ?? false).toBe(false);
});
