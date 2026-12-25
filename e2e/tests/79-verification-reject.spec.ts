import { test, expect, state, api } from "../fixtures";
import { startSmtp } from "../smtp";

// Somebody signs up with another person's email address and a password of their
// own. The owner of the address opens the mailed verification link and says "I did
// not create this account" (docs/account-pages.md).

const COL = "e2e_reject";
const EMAIL = "victim@example.com";
const SQUATTER = "squatter-pass-1";
const OWNER = "owner-pass-12345";

let smtp: Awaited<ReturnType<typeof startSmtp>>;

test.beforeAll(async () => {
    smtp = await startSmtp(12529);
    await api("PATCH", "/api/settings", { smtp: { enabled: true, host: "127.0.0.1", port: 12529, tls: false } });
    await api("POST", "/api/collections", { name: COL, type: "auth", createRule: "", passwordAuth: { enabled: true, identityFields: ["email"] } });
});

test.afterAll(async () => {
    await api("PATCH", "/api/settings", { smtp: { enabled: false } });
    await smtp.close();
});

function post(path: string, body: unknown) {
    return fetch(`${state().base}/api/collections/${COL}/${path}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
    });
}

const signIn = async (password: string) => (await post("auth-with-password", { identity: EMAIL, password })).status;

test("the owner of the address takes a pre-registered account over from the verification page", async ({ guarded: page }) => {
    // the sign-up is anonymous, as a stranger would do it
    const created = await post("records", { email: EMAIL, password: SQUATTER, passwordConfirm: SQUATTER });
    expect(created.status).toBe(200);
    const { id } = (await created.json()) as { id: string };
    expect((await post("request-verification", { email: EMAIL })).status).toBe(204);

    const mail = await smtp.waitFor((m) => m.to.some((t) => t.includes(EMAIL)));
    const path = mail.text.match(/\/auth\/confirm-verification\/[A-Za-z0-9._-]+/)?.[0] ?? "";
    expect(path).not.toBe("");

    // opening the link says which account it is, and changes nothing
    await page.goto(path);
    await expect(page.locator("main")).toContainText(EMAIL);
    await expect(page.locator("#next")).toBeHidden();
    expect((await api("GET", `/api/collections/${COL}/records/${id}`)).verified).toBe(false);
    expect(await signIn(SQUATTER)).toBe(200);

    await page.getByRole("button", { name: "I did not create this account" }).click();
    await expect(page.locator("#status")).toContainText("The account is yours now");
    await expect(page.locator("#form")).toBeHidden();
    expect(await signIn(SQUATTER)).toBe(400);
    expect((await api("GET", `/api/collections/${COL}/records/${id}`)).verified).toBe(true);

    // and the owner sets a sign-in of their own
    await page.getByRole("link", { name: "Set up your own sign-in" }).click();
    await expect(page).toHaveURL(/\/auth\/confirm-password-reset\//);
    await page.getByLabel("New password", { exact: true }).fill(OWNER);
    await page.getByLabel("Confirm the new password").fill(OWNER);
    await page.getByRole("button", { name: "Save the new password" }).click();
    await expect(page.locator("#status")).toContainText("Your password has been changed");

    expect(await signIn(OWNER)).toBe(200);
    expect(await signIn(SQUATTER)).toBe(400);
});
