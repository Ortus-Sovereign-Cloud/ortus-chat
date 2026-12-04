// Chat (WebChat) between two people: a channel, an invitation, messages
// arriving live, a thread with a recorded decision, a reaction.
import { expect, test, type Page } from "@playwright/test";
import en from "../src/locales/en.js";
import { axe } from "./axe.js";

const headers = { "X-Requested-With": "ortus" };

async function newcomer(owner: Page, name: string, email: string, browser: import("@playwright/test").Browser): Promise<Page> {
  const r = await owner.request.post("/api/v1/admin/users", { headers, data: { email, name } });
  expect(r.status()).toBe(200);
  const link = new URL((await r.json()).link);
  const page = await (await browser.newContext({ storageState: { cookies: [], origins: [] } })).newPage();
  await page.goto(link.pathname + link.hash);
  await expect(page).toHaveURL(/\/welcome$/);
  return page;
}

test("two people talk in a channel and record a decision", async ({ page, browser }) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  const marek = await newcomer(page, "Marek Nowak", `marek-${Date.now()}@ministry.example`, browser);
  const marekEmail = await marek.evaluate(async () => (await (await fetch("/api/v1/me", { headers: { "X-Requested-With": "ortus" } })).json()).email);

  // Olena makes #flood-response and invites Marek.
  await page.goto("/chat");
  const olena = page.locator("ortus-chat-main");
  await olena.getByRole("button", { name: en.newRoomOrMessage }).first().click();
  const dialog = olena.getByRole("dialog", { name: en.newConversation });
  await dialog.getByLabel(en.roomName, { exact: true }).fill("flood-response");
  await dialog.getByLabel(en.roomTopic).fill("River levels and shelters");
  const people = dialog.getByRole("combobox", { name: en.invitePeople });
  await people.fill(marekEmail);
  await people.press("Enter");
  await expect(dialog.getByRole("button", { name: /^Remove / })).toHaveCount(1);
  await dialog.getByRole("button", { name: en.createRoom }).click();
  await expect(olena.getByRole("heading", { level: 1 })).toHaveText("# flood-response");

  // Marek accepts and sees what Olena writes, as she writes it.
  await marek.goto("/chat");
  const his = marek.locator("ortus-chat-main");
  await his.getByRole("button", { name: /flood-response/ }).click();
  await his.getByRole("button", { name: en.join }).click();
  await expect(his.getByRole("textbox", { name: /Message/ })).toBeVisible();
  const box = olena.getByRole("textbox", { name: /Message/ });
  await box.fill("Water level at the bridge gauge is 4.2 m and rising. Do we close the road now?");
  await box.press("Enter");
  const alert = his.getByRole("region", { name: en.messages }).getByRole("article", { name: "Message from Olena Hrytsenko" });
  await expect(alert).toContainText("4.2 m and rising");

  // A thread: Marek answers, Olena records the decision.
  await alert.hover();
  await alert.getByRole("button", { name: en.replyInThread }).click();
  const thread = his.getByRole("complementary", { name: en.thread });
  await thread.getByRole("textbox", { name: en.replyToThread }).fill("Yes. Forecast says another 30 cm by noon.");
  await thread.getByRole("button", { name: en.reply }).click();
  await expect(olena.getByRole("button", { name: "1 reply" })).toBeVisible();
  await olena.getByRole("button", { name: "1 reply" }).click();
  const hers = olena.getByRole("complementary", { name: en.thread });
  await expect(hers).toContainText("Forecast says another 30 cm");
  await hers.getByRole("textbox", { name: en.replyToThread }).fill("Agreed. Closing R-12 at 11:30, Marek owns comms.");
  await hers.getByLabel(en.recordAsDecision).check();
  await hers.getByRole("button", { name: en.reply }).click();
  await expect(hers.getByRole("note")).toContainText(en.decisionRecorded);
  await expect(thread.getByRole("note")).toContainText("Closing R-12 at 11:30", { timeout: 10_000 });

  // A reaction reaches the other side.
  await alert.hover();
  await alert.getByRole("button", { name: "React with 👍" }).click();
  await expect(olena.getByRole("region", { name: en.messages }).getByRole("button", { name: "👍 from 1 person" })).toBeVisible({ timeout: 10_000 });
  await page.screenshot({ path: "test-results/chat.png" });
  expect(errors).toEqual([]);
  await marek.context().close();
});

test("rooms that could not be loaded say so and can be loaded again", async ({ page }) => {
  // The rooms fail to load: the screen says so, not "no rooms yet".
  await page.route("**/api/v1/chat/rooms", (route) => route.fulfill({ status: 503, contentType: "application/json", body: "{}" }));
  await page.goto("/chat");
  const chat = page.locator("ortus-chat-main");
  await expect(chat.getByRole("alert")).toHaveText(en.roomsFailed);
  await expect(chat.getByText(en.noRoom)).toHaveCount(0);
  // Back again: trying again shows the rooms.
  await page.unroute("**/api/v1/chat/rooms");
  await chat.getByRole("button", { name: en.tryAgain }).click();
  await expect(chat.getByRole("alert")).toHaveCount(0);
});

test("a message is edited and deleted in a dialog of the page", async ({ page }) => {
  await page.goto("/chat");
  const chat = page.locator("ortus-chat-main");
  await chat.getByRole("button", { name: en.newRoomOrMessage }).first().click();
  const made = chat.getByRole("dialog", { name: en.newConversation });
  const name = `edits-${Date.now()}`;
  await made.getByLabel(en.roomName, { exact: true }).fill(name);
  await made.getByRole("button", { name: en.createRoom }).click();
  await expect(chat.getByRole("heading", { level: 1 })).toHaveText(`# ${name}`);
  await chat.getByRole("textbox", { name: /Message/ }).fill("Gauge at 4.1 m");
  await chat.getByRole("textbox", { name: /Message/ }).press("Enter");
  const message = chat.locator("article, li").filter({ hasText: "Gauge at 4.1 m" }).first();
  await expect(message).toBeVisible();
  // The message's actions show on hover; the click goes to the button itself.
  await message.locator(".actions button", { hasText: new RegExp(`^${en.edit}$`) }).dispatchEvent("click");
  const editing = chat.getByRole("dialog", { name: en.editMessage });
  await editing.getByRole("textbox").fill("Gauge at 4.2 m");
  await editing.getByRole("button", { name: en.save }).click();
  await expect(chat.getByText("Gauge at 4.2 m")).toBeVisible();
  const edited = chat.locator("article, li").filter({ hasText: "Gauge at 4.2 m" }).first();
  await edited.locator(".actions button", { hasText: new RegExp(`^${en.delete}$`) }).dispatchEvent("click");
  const deleting = chat.getByRole("dialog", { name: en.deleteSure });
  await deleting.getByRole("button", { name: en.delete }).click();
  await expect(chat.getByText("Gauge at 4.2 m")).toBeHidden();
});

test("the new conversation dialog takes focus, closes with Escape and gives focus back", async ({ page }) => {
  await page.goto("/chat");
  const chat = page.locator("ortus-chat-main");
  const open = chat.getByRole("button", { name: en.newRoomOrMessage }).first();
  await open.focus();
  await page.keyboard.press("Enter");
  const dialog = chat.getByRole("dialog", { name: en.newConversation });
  await expect(dialog.getByLabel(en.roomName, { exact: true })).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);
  await expect(open).toBeFocused();
  // Cancel gives focus back too.
  // One press: pressing again while it opens would close it.
  await open.press("Enter");
  await expect(dialog.getByLabel(en.roomName, { exact: true })).toBeFocused();
  await dialog.getByRole("button", { name: en.cancel }).click();
  await expect(dialog).toHaveCount(0);
  await expect(open).toBeFocused();
});

// Calls are not installed in this test program: the apps list says they
// are, and the room's call is empty.
async function withCalls(page: Page): Promise<void> {
  await page.route("**/api/v1/apps", async (route) => {
    const response = await route.fetch();
    const body = await response.json();
    body.apps = [...(body.apps ?? []), { id: "calls" }];
    await route.fulfill({ response, json: body });
  });
  await page.route("**/api/v1/calls/rooms/**", (route) => route.fulfill({ json: { call: null } }));
}

const shots = "test-results/screens";

test("a room's header shows its topic and people, starts a call and opens its details", async ({ page, browser }) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await withCalls(page);
  const stamp = Date.now();
  const ivan = await newcomer(page, "Ivan Petrenko", `ivan-${stamp}@ministry.example`, browser);
  const made = await page.request.post("/api/v1/chat/rooms", { headers, data: { kind: "channel", name: `details-${stamp}`, topic: "Shelters and roads", members: [`ivan-${stamp}@ministry.example`] } });
  const id = (await made.json()).id as string;
  // Ivan joins: two people in it.
  expect((await ivan.request.post(`/api/v1/chat/rooms/${id}/join`, { headers })).status()).toBe(200);
  await page.goto(`/chat?room=${id}`);
  const chat = page.locator("ortus-chat-main");
  const header = chat.locator("main > header");
  await expect(header.getByRole("heading", { level: 1 })).toHaveText(`# details-${stamp}`);
  await expect(header).toContainText("Shelters and roads");
  await expect(header).toContainText(en.people.other.replace("{count}", "2"));
  const call = header.getByRole("link", { name: en.startCall });
  await expect(call).toHaveAttribute("href", `/calls?room=${encodeURIComponent(id)}`);

  // The details: topic, members, notifications, leaving.
  const open = header.getByRole("button", { name: en.roomDetails });
  await open.click();
  const details = chat.getByRole("dialog", { name: en.roomDetails });
  await expect(details.getByRole("textbox", { name: en.roomTopic })).toHaveValue("Shelters and roads");
  await expect(details.getByRole("listitem")).toHaveCount(2);
  await expect(details.getByRole("listitem").filter({ hasText: "Ivan Petrenko" })).toBeVisible();
  await expect(details.getByRole("listitem").filter({ hasText: en.you })).toContainText(en.owner);
  await expect(details).toContainText(en.notificationsRoom);
  expect(await axe(page), "room details").toEqual([]);
  // A new topic shows in the header.
  await details.getByRole("textbox", { name: en.roomTopic }).fill("Shelters, roads and the bridge");
  await details.getByRole("button", { name: en.save }).click();
  await expect(header).toContainText("Shelters, roads and the bridge");
  // Escape closes it and gives focus back.
  await page.keyboard.press("Escape");
  await expect(details).toHaveCount(0);
  await expect(open).toBeFocused();

  // Leaving asks first; the room then leaves the list.
  await open.click();
  await details.getByRole("button", { name: en.leaveRoom }).click();
  const sure = chat.getByRole("dialog", { name: en.leaveSure.replace("{room}", `details-${stamp}`) });
  await sure.getByRole("button", { name: en.leave, exact: true }).click();
  await expect(chat.getByRole("complementary", { name: en.rooms }).getByRole("button", { name: new RegExp(`details-${stamp}`) })).toHaveCount(0);
  expect(errors).toEqual([]);
  await ivan.context().close();
});

test("the new conversation dialog: tabs, who can join, people as chips, end-to-end only when allowed", async ({ page, browser }) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  // Other tests switch the policy on and off: this one answers for it.
  let encryptedRooms = false;
  await page.route("**/api/v1/chat/policy", async (route) => {
    if (route.request().method() !== "GET") return route.continue();
    const response = await route.fetch();
    const body = await response.json();
    await route.fulfill({ response, json: { ...body, encryptedRooms } });
  });
  await page.clock.setFixedTime(new Date("2026-12-04T11:58:00Z"));
  const stamp = Date.now();
  const email = `zofia-${stamp}@ministry.example`;
  const zofia = await newcomer(page, `Zofia Wiśniewska ${stamp}`, email, browser);
  await page.goto("/chat");
  const chat = page.locator("ortus-chat-main");
  await chat.getByRole("button", { name: en.newRoomOrMessage }).first().click();
  const dialog = chat.getByRole("dialog", { name: en.newConversation });
  await expect(dialog.getByRole("tab", { name: en.newRoom })).toHaveAttribute("aria-selected", "true");
  // Not allowed: no end-to-end box.
  await expect(dialog.getByRole("checkbox", { name: new RegExp(en.encryptedOption) })).toHaveCount(0);
  await expect(dialog.getByRole("radio", { name: new RegExp(en.joinPrivate) })).toBeChecked();
  const everyone = dialog.getByRole("radio", { name: new RegExp(en.joinEveryone.replace("{org}", ".+")) });
  await everyone.check();
  const name = `site-${stamp}`;
  await dialog.getByLabel(en.roomName, { exact: true }).fill(name);
  await dialog.getByLabel(en.roomTopic).fill("Site meetings and photos");

  // People: a suggestion picked, an address typed, one taken out again.
  const people = dialog.getByRole("combobox", { name: en.invitePeople });
  await people.fill(`Zofia Wiśniewska ${stamp}`.slice(0, 18));
  const option = dialog.getByRole("option", { name: new RegExp(String(stamp)) });
  await expect(option).toBeVisible();
  await option.click();
  await expect(dialog.getByRole("button", { name: `Remove Zofia Wiśniewska ${stamp}` })).toBeVisible();
  await people.fill("nobody@ministry.example");
  await people.press("Enter");
  await expect(dialog.getByRole("button", { name: /^Remove / })).toHaveCount(2);
  await dialog.getByRole("button", { name: "Remove nobody@ministry.example" }).click();
  await expect(dialog.getByRole("button", { name: /^Remove / })).toHaveCount(1);
  expect(await axe(page), "the new conversation dialog").toEqual([]);
  await page.screenshot({ path: `${shots}/next-ui-chat-new.png` });

  // The tabs, by arrow keys: a direct message has no name, and is with one person.
  await dialog.getByRole("tab", { name: en.newRoom }).focus();
  await page.keyboard.press("ArrowRight");
  await expect(dialog.getByRole("tab", { name: en.directMessage })).toHaveAttribute("aria-selected", "true");
  await expect(dialog.getByLabel(en.roomName, { exact: true })).toHaveCount(0);
  await expect(dialog.getByRole("button", { name: en.startConversation })).toBeVisible();
  await page.keyboard.press("ArrowLeft");
  await expect(dialog.getByRole("tab", { name: en.newRoom })).toHaveAttribute("aria-selected", "true");

  await dialog.getByLabel(en.roomName, { exact: true }).fill(name);
  await dialog.getByRole("button", { name: en.createRoom }).click();
  await expect(chat.getByRole("heading", { level: 1 })).toHaveText(`# ${name}`);
  // Everyone here: a channel others find; Zofia is invited.
  const listed = (await (await page.request.get("/api/v1/chat/rooms", { headers })).json()).rooms as { name: string; kind: string; id: string }[];
  const room = listed.find((r) => r.name === name)!;
  expect(room.kind).toBe("channel");
  const info = await (await page.request.get(`/api/v1/chat/rooms/${room.id}`, { headers })).json();
  expect((info.members as { state: string }[]).filter((m) => m.state === "invite")).toHaveLength(1);

  // Allowed: the box is there.
  encryptedRooms = true;
  await chat.getByRole("button", { name: en.newRoomOrMessage }).first().click();
  await expect(dialog.getByRole("checkbox", { name: new RegExp(en.encryptedOption) })).toBeVisible();

  // A direct message with Zofia.
  await dialog.getByRole("tab", { name: en.directMessage }).click();
  const with_ = dialog.getByRole("combobox", { name: en.directWith });
  await with_.fill(email);
  await with_.press("Enter");
  // One person only: the field goes once they are picked.
  await expect(with_).toBeHidden();
  await dialog.getByRole("button", { name: en.startConversation }).click();
  await expect(chat.getByRole("heading", { level: 1 })).toHaveText(`Zofia Wiśniewska ${stamp}`);
  expect(errors).toEqual([]);
  await zofia.context().close();
});

// A 2×2 PNG, for Drive's thumbnails (Drive is not in this test program).
const PNG = Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAIAAAD91JpzAAAAEElEQVR4nGPQsMkDIgYIBQAV7gNJHOkEJAAAAABJRU5ErkJggg==", "base64");

test("an image shows its Drive thumbnail inline; Attach puts a file into Drive and posts it", async ({ page }) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await withCalls(page);
  const stamp = Date.now();
  const made = await page.request.post("/api/v1/chat/rooms", { headers, data: { kind: "channel", name: `renders-${stamp}`, topic: "Harbour Library extension" } });
  const id = (await made.json()).id as string;
  const post = async (text: string, thread?: string) => (await (await page.request.post(`/api/v1/chat/rooms/${id}/messages`, { headers, data: { text, thread } })).json()).id as string;
  const render = await post("New façade renders for Wednesday, option C with the timber fins:");
  const notes = await post("Notes from the site visit");
  const broken = await post("The night view");
  await post("Yes, show C first. Keep A in the appendix.", render);
  await post("Will do. I'll put both in the review deck.", render);
  expect((await page.request.post(`/api/v1/chat/messages/${encodeURIComponent(render)}/reactions`, { headers, data: { key: "👍" } })).status()).toBe(200);

  // Drive files on three of them (the chat server asks Drive, absent here).
  const files: Record<string, { id: string; name: string; mime: string }> = {
    [render]: { id: "img-c", name: "facade-option-C-dusk.png", mime: "image/png" },
    [notes]: { id: "doc-1", name: "site-visit.pdf", mime: "application/pdf" },
    [broken]: { id: "img-x", name: "night-view.png", mime: "image/png" },
  };
  const withFile = (m: { id: string; file: unknown }) => ({ ...m, file: files[m.id] ?? m.file });
  await page.route(`**/api/v1/chat/rooms/${id}/messages*`, async (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    const response = await route.fetch();
    const body = await response.json();
    body.messages = body.messages.map(withFile);
    await route.fulfill({ response, json: body });
  });
  await page.route("**/api/v1/chat/messages/*", async (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    const response = await route.fetch();
    await route.fulfill({ response, json: withFile(await response.json()) });
  });
  await page.route("**/api/v1/drive/items/img-c/thumbnail", (route) => route.fulfill({ contentType: "image/png", body: PNG }));
  await page.route("**/api/v1/drive/items/img-c", (route) => route.fulfill({ json: { id: "img-c", name: "facade-option-C-dusk.png", size: 3_100_000, mime: "image/png", kind: "file" } }));
  await page.route("**/api/v1/drive/items/img-x/thumbnail", (route) => route.fulfill({ status: 404, json: { error: { code: "not_found", message: "No thumbnail." } } }));

  await page.clock.setFixedTime(new Date("2026-12-04T12:10:00Z"));
  await page.goto(`/chat?room=${id}`);
  const chat = page.locator("ortus-chat-main");
  const feed = chat.getByRole("region", { name: en.messages });
  // The image inline, with its name and size; the PDF and the image
  // without a thumbnail as chips.
  const image = feed.getByRole("link", { name: /facade-option-C-dusk\.png · 3\.1 MB/ });
  await expect(image).toBeVisible();
  await expect(image.locator("img")).toHaveJSProperty("naturalWidth", 2);
  await expect(feed.getByRole("link", { name: /site-visit\.pdf/ })).toContainText("PDF");
  await expect(feed.getByRole("link", { name: /night-view\.png/ }).locator("img")).toHaveCount(0);
  await expect(feed.getByRole("link", { name: /night-view\.png/ })).toContainText("PNG");
  // The reaction as a pill with its count; the replies beside it.
  await expect(feed.getByRole("button", { name: "👍 from 1 person" })).toHaveText("👍 · 1");

  // The thread as the board: its count, the first message's start, the replies.
  await feed.getByRole("button", { name: "2 replies" }).click();
  const thread = chat.getByRole("complementary", { name: en.thread });
  await expect(thread.getByRole("heading", { level: 2 })).toHaveText("Thread · 2 replies");
  await expect(thread).toContainText("New façade renders for Wednesday");
  await expect(thread.getByRole("article")).toHaveCount(2);
  await expect(thread.getByRole("button", { name: en.closeThread })).toBeVisible();
  await thread.getByRole("textbox", { name: en.replyToThread }).focus();
  await page.mouse.move(0, 0);
  await page.screenshot({ path: `${shots}/next-ui-chat-room.png` });
  expect(await axe(page), "a room with an image and a thread").toEqual([]);
  await thread.getByRole("button", { name: en.closeThread }).click();
  await expect(thread).toHaveCount(0);

  // Attach: the "Chat files" folder is made, the file goes up in a part,
  // then into the room as a Drive file.
  const asked: { folder?: unknown; upload?: unknown; part?: number; message?: unknown } = {};
  await page.route(
    (url) => url.pathname === "/api/v1/drive/items",
    (route) => route.fulfill({ json: { items: [{ id: "other", name: "Plans", kind: "folder" }], path: [], role: "owner" } }),
  );
  await page.route("**/api/v1/drive/folders", (route) => {
    asked.folder = route.request().postDataJSON();
    return route.fulfill({ json: { id: "chat-files", name: "Chat files", kind: "folder" } });
  });
  await page.route("**/api/v1/drive/uploads", (route) => {
    asked.upload = route.request().postDataJSON();
    return route.fulfill({ json: { id: "u1", partSize: 16 * 1024 * 1024 } });
  });
  await page.route("**/api/v1/drive/uploads/u1/parts/0", (route) => {
    asked.part = route.request().postDataBuffer()?.length ?? -1;
    return route.fulfill({ json: {} });
  });
  await page.route("**/api/v1/drive/uploads/u1/finish", (route) => route.fulfill({ json: { id: "new-file", name: "fixings.txt", kind: "file", size: 24, mime: "text/plain" } }));
  await page.route(`**/api/v1/chat/rooms/${id}/messages`, (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    asked.message = route.request().postDataJSON();
    return route.fulfill({ json: { id: "sent" } });
  });
  const chooser = page.waitForEvent("filechooser");
  await chat.getByRole("button", { name: en.attach }).click();
  await (await chooser).setFiles({ name: "fixings.txt", mimeType: "text/plain", buffer: Buffer.from("Fins hang from level 2.\n") });
  await expect.poll(() => asked.message).toEqual({ text: "", file: "new-file" });
  expect(asked.folder).toEqual({ name: "Chat files" });
  expect(asked.upload).toEqual({ name: "fixings.txt", size: 24, mime: "text/plain", parent: "chat-files" });
  expect(asked.part).toBe(24);
  expect(errors).toEqual([]);
});
