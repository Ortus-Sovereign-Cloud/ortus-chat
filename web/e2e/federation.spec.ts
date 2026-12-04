// Sharing a channel with partner organisations (Matrix federation), and
// inviting from the channel's details.
import { expect, test } from "@playwright/test";
import en from "../src/locales/en.js";

const headers = { "X-Requested-With": "ortus" };

test("a channel is shared with partners and invites from its details", async ({ page, browser }) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  const email = `anna-${Date.now()}@ministry.example`;
  const r = await page.request.post("/api/v1/admin/users", { headers, data: { email, name: "Anna Kowalska" } });
  expect(r.status()).toBe(200);
  const link = new URL((await r.json()).link);
  const anna = await (await browser.newContext({ storageState: { cookies: [], origins: [] } })).newPage();
  await anna.goto(link.pathname + link.hash);
  await expect(anna).toHaveURL(/\/welcome$/);

  const made = await page.request.post("/api/v1/chat/rooms", { headers, data: { kind: "channel", name: `partners-${Date.now()}` } });
  const id = (await made.json()).id as string;
  await page.goto(`/chat?room=${id}`);
  const olena = page.locator("ortus-chat-main");
  // Sharing and inviting live in the room's details.
  await olena.getByRole("button", { name: en.roomDetails }).click();
  const details = olena.getByRole("dialog", { name: en.roomDetails });
  await details.getByRole("button", { name: en.shareWithPartners }).click();
  const shared = details.getByText(en.sharedWithPartners);
  await expect(shared).toBeVisible();
  await expect(details.locator(".shared code")).toHaveText(/^!.+:/);
  await expect(details.getByRole("button", { name: en.shareWithPartners })).toHaveCount(0);

  const field = details.getByLabel(en.invite);
  await expect(field).toHaveAttribute("placeholder", en.addressesOrPartners);
  await field.fill(email);
  await details.locator("form.invite").getByRole("button", { name: en.inviteButton }).click();
  // Invited: listed among the members, the field empty again.
  await expect(details.getByRole("listitem").filter({ hasText: "Anna Kowalska" })).toContainText(en.invited);
  await expect(field).toHaveValue("");

  await anna.goto(`/chat?room=${id}`);
  await expect(anna.locator("ortus-chat-main").getByText(en.youAreInvited)).toBeVisible();
  expect(errors).toEqual([]);
});
