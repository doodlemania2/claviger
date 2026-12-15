import { test, expect, state, watch } from "../fixtures";

// A passkey reset rotates the account's token key, so a session stored in the browser from
// before it is no longer accepted. The page must fall back to the sign-in form, not show an error.
test("Passkeys page: a stored session the server rejects shows the sign-in form", async ({ browser, problems }) => {
    const { base } = state();
    const ctx = await browser.newContext({ baseURL: base });
    const page = await ctx.newPage();
    watch(page, problems);
    // the browser logs the expected 401 of the credentials call as a console error
    problems.ignore(/status of 401/);

    const key = "pb_passkeys_auth_users";
    await page.addInitScript((k) => {
        localStorage.setItem(k, JSON.stringify({ token: "x.y.z", record: { id: "abc", email: "a@b.c" } }));
    }, key);

    await page.goto("/passkeys?collection=users");

    await expect(page.locator("#anon")).toBeVisible();
    await expect(page.locator("#identity")).toBeVisible();
    await expect(page.locator("#btnLogin")).toBeVisible();
    await expect(page.getByText("Your session ended. Sign in again.")).toBeVisible();
    await expect(page.getByText("Could not load your passkeys")).toHaveCount(0);
    await expect(page.locator("#authed")).toBeHidden();
    expect(await page.evaluate((k) => localStorage.getItem(k), key)).toBeNull();
    await ctx.close();
});
