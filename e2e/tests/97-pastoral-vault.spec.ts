import { test, expect, state, api, watch, clickRegisterPasskey } from "../fixtures";
import type { BrowserContext, Page } from "@playwright/test";

// The author vault for sealed pastoral notes (#86, 86-6 stage 2): the hosted
// page /pastoral-vault/<org>, with a virtual authenticator. Chromium's CDP
// virtual authenticator can answer the WebAuthn PRF extension (hasPrf), so the
// passkey unlock is exercised for real. The no-PRF path (the page says why and
// the recovery key still works) needs an authenticator without hmac-secret and
// is not driven here.

test.describe.configure({ mode: "serial" });

const SLUG = "e2e-vault";
let orgId = "";

async function addAuthenticator(ctx: BrowserContext, page: Page, hasPrf: boolean) {
    const cdp = await ctx.newCDPSession(page);
    await cdp.send("WebAuthn.enable");
    await cdp.send("WebAuthn.addVirtualAuthenticator", {
        options: {
            protocol: "ctap2",
            transport: "internal",
            hasResidentKey: true,
            hasUserVerification: true,
            isUserVerified: true,
            automaticPresenceSimulation: true,
            hasPrf,
        } as any,
    });
}

/** Park conditional mediation, so the sign-in form does not sign itself in behind the test's clicks. */
async function parkConditionalMediation(page: Page) {
    await page.addInitScript(() => {
        const get = navigator.credentials.get.bind(navigator.credentials);
        navigator.credentials.get = (options?: CredentialRequestOptions) => {
            if (options && (options as any).mediation === "conditional") {
                return new Promise<Credential | null>((_r, reject) => {
                    options.signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
                });
            }
            return get(options);
        };
    });
}

async function signInWithPassword(page: Page) {
    const { user } = state();
    const form = page.locator("form#pw");
    await form.getByLabel("Email or username").fill(user.email);
    await form.getByLabel("Password").fill(user.password);
    await form.getByRole("button", { name: "Sign in", exact: true }).click();
}

async function registerPasskey(page: Page) {
    const { user } = state();
    await page.goto("/passkeys");
    await page.locator("#linkPasswordLogin").click();
    await page.locator("#pwEmail").fill(user.email);
    await page.locator("#pwPass").fill(user.password);
    await page.locator("#btnPwLogin").click();
    await expect(page.locator("#me")).toContainText(user.email);
    await clickRegisterPasskey(page, user.password);
    await expect(page.getByText("Passkey added.")).toBeVisible();
}

test.beforeAll(async () => {
    const org = await api("POST", "/api/orgs", { name: "E2E Vault", slug: SLUG, owner: state().user.email });
    orgId = org.id;
    await api("POST", "/api/pastoral", { name: "pastoral_notes", orgs: [orgId] });
    // the opt-in is an org setting, edited by the operator like the others
    await api("PATCH", `/api/collections/_orgs/records/${orgId}`, { settings: { pastoralVault: true } });
});

test("Vault page: set up, write a note, and unlock again with the passkey and with the recovery key", async ({ browser, problems }) => {
    // the step-up prompt and the PRF prompts reach the console as nothing, but a refused first save is a 4xx
    problems.ignore(/status of 403/);
    // /passkeys and the hosted sign-in start a discoverable passkey sign-in in the background when they load.
    // The whole suite runs from one IP and by this late spec the per-IP login-begin budget (20 a minute) can be
    // spent, so that one call may answer 429 (same reasoning as 96-walkthrough-overlay). Only that route is ignored.
    problems.ignore(/status of 429 .*\/auth-with-webauthn\/login-begin-discoverable/);
    const { base } = state();
    const ctx = await browser.newContext({ baseURL: base });
    const page = await ctx.newPage();
    watch(page, problems);
    // the vault page must never send PRF key material to the server: no register-finish body carries prf results
    const finishBodies: string[] = [];
    page.on("request", (req) => {
        if (req.method() === "POST" && req.url().includes("/register-finish")) finishBodies.push(req.postData() || "");
    });
    await parkConditionalMediation(page);
    await addAuthenticator(ctx, page, true);
    await registerPasskey(page);

    await page.goto(`/pastoral-vault/${SLUG}`);
    await signInWithPassword(page);

    // the page says the limit and the break-glass rule up front
    await expect(page.getByText("it does not defend against a host that changes the page's code")).toBeVisible();
    await expect(page.getByText("Break-glass access is disabled for vault notes")).toBeVisible();
    await expect(page.getByRole("note").filter({ hasText: "your vault notes are gone for good" })).toBeVisible();

    // the recovery key must be typed back before setup can finish
    await page.locator("#rkMake").click();
    const code = (await page.locator("#rkCode").textContent())!.trim();
    expect(code).toMatch(/^([0-9A-Z]{4}-){8}[0-9A-Z]{4}$/);
    await expect(page.locator("#finish")).toBeHidden();

    await page.locator("#rkRetype").fill("0000-0000-0000-0000-0000-0000-0000-0000-0000");
    await page.getByRole("button", { name: "Check my recovery key" }).click();
    await expect(page.locator("#vstatus")).toBeVisible();
    await expect(page.locator("#finish")).toBeHidden();

    await page.locator("#rkRetype").fill(code.toLowerCase());
    await page.getByRole("button", { name: "Check my recovery key" }).click();
    await expect(page.locator("#vstatus")).toContainText("Recovery key checked");

    // the passkey slot (PRF)
    // the existing passkey (made on /passkeys without a prf request) cannot answer PRF: the page says so
    await page.locator("#prfAdd").click();
    await expect(page.locator("#vstatus")).toContainText("does not support unlocking with a passkey");
    // (the passkey slot is optional: #finish stays available, the recovery key alone is enough)

    // a passkey made for the purpose asks for PRF at creation, which the virtual authenticator needs before it
    // will answer PRF (the plain /passkeys registration above does not ask, so #prfAdd reports "no PRF")
    await page.locator("#prfNew").click();
    await expect(page.locator("#vstatus")).toContainText("The passkey can now unlock the vault");
    // the passkey made here went through register-finish, and none of that traffic carried prf results
    expect(finishBodies.length).toBeGreaterThan(0);
    for (const body of finishBodies) {
        const results = JSON.parse(body)?.clientExtensionResults?.prf?.results;
        expect(results).toBeUndefined();
        expect(body).not.toMatch(/"first"|"second"/);
    }
    await page.locator("#finish").click();
    await expect(page.locator("#vstatus")).toContainText("Your vault is ready");
    await expect(page.locator("#notes")).toBeVisible();

    // write a note
    const secret = "The family at number 12 is struggling; please pray.";
    await page.locator("#noteText").fill(secret);
    await page.getByRole("button", { name: "Encrypt and save" }).click();
    await expect(page.locator("#vstatus")).toContainText("encrypted and saved");

    // the server holds ciphertext only: neither the text nor the recovery key is anywhere in what it stores
    const rows = await api("GET", "/api/collections/pastoral_notes/records");
    expect(rows.items).toHaveLength(1);
    expect(rows.items[0].vault).toBe(true);
    expect(rows.items[0].sealed).toBe(true);
    expect(rows.items[0].body).toMatch(/^clv1\./);
    const keys = await api("GET", "/api/collections/_pastoralVaultKeys/records");
    expect(keys.items).toHaveLength(1);
    const stored = JSON.stringify([rows, keys]);
    expect(stored).not.toContain("struggling");
    expect(stored).not.toContain(code.replace(/-/g, ""));

    // lock, then unlock with the passkey
    await page.locator("#lock").click();
    await expect(page.locator("#unlock")).toBeVisible();
    await page.locator("#unlockPrf").click();
    await expect(page.locator("#notes")).toBeVisible();
    await page.getByRole("button", { name: "Open" }).click();
    await expect(page.locator("#noteList pre")).toHaveText(secret);

    // locking empties the opened text and the recovery key from the page
    await page.locator("#lock").click();
    await expect(page.locator("#unlock")).toBeVisible();
    expect(await page.locator("#noteList").innerText()).toBe("");
    expect(await page.locator("#rkCode").innerText()).toBe("");
    expect(await page.locator("#noteText").inputValue()).toBe("");

    // a fresh page load: locked again, and the recovery key opens it
    await page.reload();
    await expect(page.locator("#unlock")).toBeVisible();
    await page.locator("#unlockKey").fill("1111-1111-1111-1111-1111-1111-1111-1111-1111");
    await page.getByRole("button", { name: "Unlock with recovery key" }).click();
    await expect(page.locator("#vstatus")).toBeVisible();
    await expect(page.locator("#notes")).toBeHidden();
    await page.locator("#unlockKey").fill(code);
    await page.getByRole("button", { name: "Unlock with recovery key" }).click();
    await expect(page.locator("#notes")).toBeVisible();
    await page.getByRole("button", { name: "Open" }).click();
    await expect(page.locator("#noteList pre")).toHaveText(secret);

    // break-glass is refused for the note, with a clear message
    const note = rows.items[0];
    const res = await fetch(base + "/api/breakglass", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: state().token },
        body: JSON.stringify({ collection: "pastoral_notes", recordId: note.id, reason: "a long enough reason to ask", basis: "safety" }),
    });
    expect(res.ok).toBe(false);

    await ctx.close();
});
