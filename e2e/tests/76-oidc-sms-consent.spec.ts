import { test, expect, state, api, watch } from "../fixtures";
import { authorizeUrl, pkce } from "../oidc";

// The hosted sign-in page's text-code step shows the carrier opt-in consent line and the Terms and
// Privacy links at the phone field when the collection sets senderName, termsUrl and privacyUrl.

const REDIRECT = "http://localhost:19002/callback";
const TERMS = "https://example.com/terms";
const PRIVACY = "https://example.com/privacy";

let clientId = "";

test.beforeAll(async () => {
    await api("POST", "/api/collections", {
        name: "e2e_sms_consent",
        type: "auth",
        fields: [{ name: "phone", type: "text", max: 20 }, { name: "phoneVerified", type: "bool" }],
        indexes: ["CREATE UNIQUE INDEX idx_e2e_sms_consent_phone ON e2e_sms_consent (phone) WHERE phone != ''"],
        smsOtp: { enabled: true, phoneField: "phone", verifiedField: "phoneVerified", allowedRegions: ["US"] },
    });
    const client = await api("POST", "/api/oidc/clients", {
        name: "E2E SMS consent app",
        authCollection: "e2e_sms_consent",
        redirectUris: [REDIRECT],
        firstParty: true,
    });
    clientId = client.clientId;
});

test.afterAll(async () => {
    await api("DELETE", "/api/collections/e2e_sms_consent");
});

async function open(browser: any, problems: any) {
    const ctx = await browser.newContext({ baseURL: state().base });
    const page = await ctx.newPage();
    watch(page, problems);
    await page.goto(
        authorizeUrl(state().base, {
            client_id: clientId,
            redirect_uri: REDIRECT,
            response_type: "code",
            scope: "openid",
            state: "st-sms",
            nonce: "nonce-sms",
            code_challenge: pkce().challenge,
            code_challenge_method: "S256",
        }),
    );
    await expect(page.getByLabel("Mobile number")).toBeVisible();
    return page;
}

test("OIDC login page: the consent line always shows, with the app name and no links when nothing is set", async ({ browser, problems }) => {
    const appName = (await api("GET", "/api/settings")).meta.appName;
    const page = await open(browser, problems);
    await expect(page.locator("#smsConsent")).toBeVisible();
    await expect(page.locator("#smsConsent")).toContainText(`by text from ${appName}.`);
    await expect(page.getByRole("link", { name: "Terms" })).toHaveCount(0);
    await expect(page.getByRole("link", { name: "Privacy Policy" })).toHaveCount(0);
});

test("OIDC login page: links only still show the sentence, with the app name", async ({ browser, problems }) => {
    const appName = (await api("GET", "/api/settings")).meta.appName;
    await api("PATCH", "/api/collections/e2e_sms_consent", {
        smsOtp: { enabled: true, phoneField: "phone", verifiedField: "phoneVerified", allowedRegions: ["US"], termsUrl: TERMS },
    });
    const page = await open(browser, problems);
    const form = page.locator("#smsPhone");
    await expect(form.getByText(`by text from ${appName}.`)).toBeVisible();
    await expect(form.getByRole("link", { name: "Terms" })).toHaveAttribute("href", TERMS);
    await expect(form.getByRole("link", { name: "Privacy Policy" })).toHaveCount(0);
});

test("OIDC login page: the consent line and both links sit with the phone field", async ({ browser, problems }) => {
    await api("PATCH", "/api/collections/e2e_sms_consent", {
        smsOtp: { enabled: true, phoneField: "phone", verifiedField: "phoneVerified", allowedRegions: ["US"], senderName: "Example Co", termsUrl: TERMS, privacyUrl: PRIVACY },
    });
    const page = await open(browser, problems);

    const form = page.locator("#smsPhone");
    await expect(form.getByText("By entering your number and tapping Text me a code, you agree to get a one-time sign-in code by text from Example Co. One text per request. Msg & data rates may apply.")).toBeVisible();
    await expect(form.getByText("Reply STOP to opt out, HELP for help.")).toBeVisible();

    const terms = form.getByRole("link", { name: "Terms" });
    const privacy = form.getByRole("link", { name: "Privacy Policy" });
    await expect(terms).toBeVisible();
    await expect(terms).toHaveAttribute("href", TERMS);
    await expect(terms).toHaveAttribute("target", "_blank");
    await expect(terms).toHaveAttribute("rel", "noopener noreferrer");
    await expect(privacy).toBeVisible();
    await expect(privacy).toHaveAttribute("href", PRIVACY);
});
