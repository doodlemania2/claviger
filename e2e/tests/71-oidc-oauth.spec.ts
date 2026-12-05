import { test, expect, state, api, watch } from "../fixtures";
import { authorizeUrl, pkce } from "../oidc";
import { createServer, type Server } from "node:http";

// #140: the hosted /oidc/login page offers the auth collection's OAuth2 providers.
// The provider is a local stand-in that answers the three requests of the code flow.

const REDIRECT = "http://localhost:19001/callback";
const PROVIDER = "http://127.0.0.1:19002";

let rp: Server;
let idp: Server;
const seen: { authorize: URL[] } = { authorize: [] };

test.beforeAll(async () => {
    rp = createServer((_req, res) => res.writeHead(200, { "Content-Type": "text/plain" }).end("relying party"));
    await new Promise<void>((ok) => rp.listen(19001, "127.0.0.1", ok));

    const { user } = state();
    idp = createServer((req, res) => {
        const url = new URL(req.url ?? "/", PROVIDER);
        if (url.pathname === "/authorize") {
            seen.authorize.push(url);
            const to = new URL(url.searchParams.get("redirect_uri")!);
            to.searchParams.set("code", "mock-code");
            to.searchParams.set("state", url.searchParams.get("state")!);
            return res.writeHead(302, { Location: to.toString() }).end();
        }
        if (url.pathname === "/authorize-formpost") {
            // like Apple (response_mode=form_post): the answer comes back as a cross-site POST
            const to = url.searchParams.get("redirect_uri")!;
            const st = url.searchParams.get("state")!;
            return res
                .writeHead(200, { "Content-Type": "text/html" })
                .end(`<!doctype html><title>Sign in</title><form method="post" action="${to}"><input type="hidden" name="code" value="mock-code"><input type="hidden" name="state" value="${st}"><input type="hidden" name="user" value='{"name":{"firstName":"Mock","lastName":"Person"}}'></form><script>document.forms[0].submit()</script>`);
        }
        if (url.pathname === "/authorize-hold") {
            // shows where it would send the browser, and stops there
            const to = new URL(url.searchParams.get("redirect_uri")!);
            to.searchParams.set("code", "mock-code");
            to.searchParams.set("state", url.searchParams.get("state")!);
            return res.writeHead(200, { "Content-Type": "text/plain" }).end(to.toString());
        }
        if (url.pathname === "/authorize-deny") {
            // the person cancels at the provider
            const to = new URL(url.searchParams.get("redirect_uri")!);
            to.searchParams.set("error", "access_denied");
            to.searchParams.set("state", url.searchParams.get("state")!);
            return res.writeHead(302, { Location: to.toString() }).end();
        }
        if (url.pathname === "/token") {
            return res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify({ access_token: "mock-token", token_type: "Bearer", expires_in: 3600 }));
        }
        if (url.pathname === "/userinfo") {
            return res
                .writeHead(200, { "Content-Type": "application/json" })
                .end(JSON.stringify({ sub: "mock-subject-1", email: user.email, email_verified: true, name: "Mock Person" }));
        }
        res.writeHead(404).end();
    });
    await new Promise<void>((ok) => idp.listen(19002, "127.0.0.1", ok));
});

test.afterAll(async () => {
    await new Promise((ok) => rp.close(ok));
    await new Promise((ok) => idp.close(ok));
    await api("PATCH", "/api/collections/users", { oauth2: { enabled: false, providers: [] } });
});

test("OIDC login page: sign in with an OAuth2 provider in the same window", async ({ browser, problems }) => {
    const { base } = state();

    // no provider configured: no button
    const client = await api("POST", "/api/oidc/clients", {
        name: "E2E OAuth app",
        authCollection: "users",
        redirectUris: [REDIRECT],
        firstParty: true,
    });

    const plain = await browser.newContext({ baseURL: base });
    const p0 = await plain.newPage();
    watch(p0, problems);
    const first = pkce();
    const authz = (st: string, c: string) =>
        authorizeUrl(base, { client_id: client.clientId, redirect_uri: REDIRECT, response_type: "code", scope: "openid profile email", state: st, code_challenge: c, code_challenge_method: "S256" });
    await p0.goto(authz("st-0", first.challenge));
    await expect(p0.getByLabel("Email or username")).toBeVisible();
    await expect(p0.locator("#oauthBox")).toBeHidden();
    await plain.close();

    // a provider is configured on the collection
    await api("PATCH", "/api/collections/users", {
        oauth2: {
            enabled: true,
            providers: [
                {
                    name: "oidc",
                    displayName: "Mock Microsoft",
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

    const ctx = await browser.newContext({ baseURL: base });
    const page = await ctx.newPage();
    watch(page, problems);
    const second = pkce();
    await page.goto(authz("st-1", second.challenge));
    await expect(page).toHaveURL(/\/oidc\/login\?authRequestID=/);

    const button = page.getByRole("button", { name: "Continue with Mock Microsoft" });
    await expect(button).toBeVisible();
    await expect(page.getByLabel("Email or username")).toBeVisible(); // password sign-in is still there

    // one window only, like an app's sign-in sheet (iOS ASWebAuthenticationSession)
    let popups = 0;
    page.on("popup", () => popups++);
    await button.click();

    // the page went to the provider with a same-window state and our redirect URI, and came back
    await page.waitForURL(/localhost:19001\/callback/, { timeout: 30_000 });
    const cb = new URL(page.url());
    expect(cb.searchParams.get("state")).toBe("st-1");
    expect(cb.searchParams.get("code")).toBeTruthy();

    expect(seen.authorize.length).toBe(1);
    const q = seen.authorize[0].searchParams;
    expect(q.get("redirect_uri")).toBe(`${base}/api/oauth2-redirect`);
    expect(q.get("client_id")).toBe("mock-client");
    expect(q.get("code_challenge_method")).toBe("S256");
    expect(q.get("state")!).toMatch(/^clvsw_[A-Za-z0-9]{40}$/);
    expect(popups).toBe(0);

    await ctx.close();
});

async function providerAt(authPath: string) {
    await api("PATCH", "/api/collections/users", {
        oauth2: {
            enabled: true,
            providers: [
                {
                    name: "oidc",
                    displayName: "Mock Microsoft",
                    clientId: "mock-client",
                    clientSecret: "mock-secret",
                    authURL: `${PROVIDER}${authPath}`,
                    tokenURL: `${PROVIDER}/token`,
                    userInfoURL: `${PROVIDER}/userinfo`,
                    pkce: true,
                },
            ],
        },
    });
}

test("OIDC login page: an answer posted back like Apple's (form_post) completes in the same window", async ({ browser, problems }) => {
    const { base } = state();
    await providerAt("/authorize-formpost");
    const client = await api("POST", "/api/oidc/clients", { name: "E2E OAuth form_post app", authCollection: "users", redirectUris: [REDIRECT], firstParty: true });

    const ctx = await browser.newContext({ baseURL: base });
    const page = await ctx.newPage();
    watch(page, problems);
    let popups = 0;
    page.on("popup", () => popups++);
    const k = pkce();
    await page.goto(
        authorizeUrl(base, { client_id: client.clientId, redirect_uri: REDIRECT, response_type: "code", scope: "openid profile email", state: "st-post", code_challenge: k.challenge, code_challenge_method: "S256" }),
    );
    await page.getByRole("button", { name: "Continue with Mock Microsoft" }).click();
    await page.waitForURL(/localhost:19001\/callback/, { timeout: 30_000 });
    expect(new URL(page.url()).searchParams.get("state")).toBe("st-post");
    expect(popups).toBe(0);
    await ctx.close();
});

test("OIDC login page: cancelling at the provider comes back with a message", async ({ browser, problems }) => {
    const { base } = state();
    await providerAt("/authorize-deny");
    const client = await api("POST", "/api/oidc/clients", { name: "E2E OAuth deny app", authCollection: "users", redirectUris: [REDIRECT], firstParty: true });

    const ctx = await browser.newContext({ baseURL: base });
    const page = await ctx.newPage();
    watch(page, problems);
    problems.ignore(/400 \(Bad Request\) @ .*\/api\/oauth2-same-window\/finish/); // the expected "provider" answer
    const k = pkce();
    await page.goto(
        authorizeUrl(base, { client_id: client.clientId, redirect_uri: REDIRECT, response_type: "code", scope: "openid profile email", state: "st-deny", code_challenge: k.challenge, code_challenge_method: "S256" }),
    );
    await page.getByRole("button", { name: "Continue with Mock Microsoft" }).click();
    await expect(page.locator("#status")).toContainText("did not complete");
    await expect(page).toHaveURL(/\/oidc\/login\?authRequestID=[^#]*$/); // nothing left in the fragment
    await expect(page.getByRole("button", { name: "Continue with Mock Microsoft" })).toBeEnabled();
    await expect(page.getByLabel("Email or username")).toBeVisible();
    await ctx.close();
});

test("OIDC login page: a return link opened in another browser is refused", async ({ browser, problems }) => {
    const { base } = state();
    await providerAt("/authorize-hold");
    const client = await api("POST", "/api/oidc/clients", { name: "E2E OAuth other browser app", authCollection: "users", redirectUris: [REDIRECT], firstParty: true });

    // browser A starts and the provider answers, but A never comes back to the page
    const a = await browser.newContext({ baseURL: base });
    const pa = await a.newPage();
    watch(pa, problems);
    const k = pkce();
    await pa.goto(
        authorizeUrl(base, { client_id: client.clientId, redirect_uri: REDIRECT, response_type: "code", scope: "openid profile email", state: "st-other", code_challenge: k.challenge, code_challenge_method: "S256" }),
    );
    await pa.getByRole("button", { name: "Continue with Mock Microsoft" }).click();
    await pa.waitForURL(/127\.0\.0\.1:19002\/authorize-hold/);
    const redirect = (await pa.locator("body").innerText()).trim();
    const answered = await a.request.get(redirect, { maxRedirects: 0 });
    expect(answered.status()).toBe(303);
    const location = answered.headers()["location"] ?? "";
    expect(location).toMatch(/^\/oidc\/login\?authRequestID=[^#]+#oauth2=clvsw_/);

    // browser A's sign-in page itself does not open elsewhere (the auth request is bound to A),
    // so B tries A's returned state on its own sign-in page: no binding cookie, nothing handed over
    const state_ = location.split("#oauth2=")[1];
    const b = await browser.newContext({ baseURL: base });
    const pb0 = await b.newPage();
    watch(pb0, problems);
    const kb = pkce();
    await pb0.goto(
        authorizeUrl(base, { client_id: client.clientId, redirect_uri: REDIRECT, response_type: "code", scope: "openid profile email", state: "st-other-b", code_challenge: kb.challenge, code_challenge_method: "S256" }),
    );
    await expect(pb0).toHaveURL(/\/oidc\/login\?authRequestID=/);
    const pb = await b.newPage(); // a fresh load, so the page script reads the fragment
    watch(pb, problems);
    problems.ignore(/400 \(Bad Request\) @ .*\/api\/oauth2-same-window\/finish/);
    await pb.goto(pb0.url() + "#oauth2=" + state_);
    await expect(pb.locator("#status")).toContainText("another browser");
    expect(pb.url()).not.toContain("localhost:19001");

    await a.close();
    await b.close();
});
