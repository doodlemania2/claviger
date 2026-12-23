import { test, expect, state, api, watch } from "../fixtures";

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
    await expect(page.locator("#who")).toHaveText(s.email);
    await expect(page.locator("#passkey")).toBeHidden();
    await expect(page.locator("#delete")).toBeHidden();

    await page.getByLabel("Password").fill("wrong");
    await page.getByRole("button", { name: "Continue", exact: true }).click();
    await expect(page.getByRole("alert")).toHaveText("The password is not right.");

    await page.getByLabel("Password").fill(s.password);
    await page.getByRole("button", { name: "Continue", exact: true }).click();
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

    for (const [i, want] of [s.email, ""].entries()) {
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
