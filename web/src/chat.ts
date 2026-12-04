// Chat (board WebChat): channels and direct messages on the side, the
// open room in the middle, a thread on the right with its recorded
// decision, which can become a task. Everything new arrives live.
import { ApiError, LitElement, LocalizeController, call, controls, css, customElement, html, nothing, state, type TemplateResult } from "ortus-kit";
import { ESCROW_NOT_ACCEPTED, ESCROW_UNSIGNED, Sealer, type EscrowInfo, type RecoveryState, type Sealed, type VerificationView } from "./e2e.js";
import { EMOJI, EMOJI_NAMES } from "./verify.js";
import { decodeQr } from "./qrscan.js";

/** A verification QR code as SVG: dark modules on white, with the quiet zone (cameras need both, in any theme). */
function qrSvg(modules: boolean[][], label: string) {
  const n = modules.length;
  const size = n + 8;
  let d = "";
  modules.forEach((row, y) => row.forEach((dark, x) => dark && (d += `M${x + 4} ${y + 4}h1v1h-1z`)));
  return html`<svg class="qr" data-testid="verify-qr" role="img" aria-label=${label} viewBox="0 0 ${size} ${size}" shape-rendering="crispEdges">
    <rect width=${size} height=${size} fill="#fff"></rect><path d=${d} fill="#000"></path>
  </svg>`;
}
import { t } from "./i18n.js";

interface RoomItem {
  id: string;
  kind: "channel" | "private" | "direct";
  name: string;
  topic: string;
  label: string | null;
  state: string;
  unread: number;
  lastSeq: number;
  encrypted: boolean;
  federated: boolean;
  roomId?: string;
  with?: string[];
}

interface Member {
  id: string;
  state: string;
  role: string;
}

interface Person {
  name: string;
  email?: string;
  local: boolean;
}

interface Message {
  id: string;
  room: string;
  seq: number;
  sender: string;
  user: string | null;
  thread: string | null;
  text: string;
  mentions: string[] | null;
  at: number;
  editedAt: number | null;
  deleted: boolean;
  decision: number | null;
  replies: number | null;
  reactions: { key: string; who: string[] }[];
  file: { id: string; name: string; mime: string } | null;
  /** An end-to-end room's message as the server keeps it. */
  sealed?: Sealed | null;
  /** A sealed message this device cannot open. */
  locked?: boolean;
  /** Opened with a key from the backup only: the sender is not confirmed. */
  fromBackup?: boolean;
  /** Posted by an incoming hook (an alert source). */
  hook?: { name: string; alert: boolean } | null;
}

const TONES = ["#a5b4ff", "#f9b77a", "#6ee0d0", "#d4f27a", "#ffa39a", "#eceef3"];
const REACTIONS = ["👍", "❤️", "🎉", "✅"];

/** A colleague picked in the new-conversation dialog (by address). */
interface Pick {
  name: string;
  email: string;
}

/** The paperclip (Attach) and Drive's folder (a file from Drive), the lock of end-to-end rooms and the details (i). */
const clipIcon = html`<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M21 12.5 12.7 20.8a5 5 0 0 1-7.1-7.1l8.5-8.5a3.3 3.3 0 0 1 4.7 4.7L10.3 18.4a1.7 1.7 0 0 1-2.4-2.4l7.8-7.8" /></svg>`;
const driveIcon = html`<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2Z" /></svg>`;
const lockIcon = html`<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="5" y="11" width="14" height="10" rx="2" /><path d="M8 11V7a4 4 0 0 1 8 0v4" /></svg>`;
const infoIcon = html`<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="9" /><path d="M12 11v5M12 8h.01" /></svg>`;
const sendIcon = html`<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 19V5M5 12l7-7 7 7" /></svg>`;

/** This browser as people know it: its name and system, from the user agent. */
function browserName(): string {
  const ua = navigator.userAgent;
  const browser = /Edg\//.test(ua) ? "Edge" : /Firefox\//.test(ua) ? "Firefox" : /OPR\//.test(ua) ? "Opera" : /Chrome\//.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : "";
  const system = /Android/.test(ua) ? "Android" : /iPhone|iPad/.test(ua) ? "iOS" : /Mac OS X/.test(ua) ? "macOS" : /Windows/.test(ua) ? "Windows" : /Linux/.test(ua) ? "Linux" : "";
  return [browser, system].filter(Boolean).join(", ");
}

/** A file's size in the reader's language (kB or MB). */
function fileSize(bytes: number): string {
  const mb = bytes >= 1_000_000;
  return new Intl.NumberFormat(lang(), { style: "unit", unit: mb ? "megabyte" : "kilobyte", maximumFractionDigits: 1 }).format(mb ? bytes / 1_000_000 : Math.max(1, Math.round(bytes / 1000)));
}

/** The back button's arrow; it points the other way right to left. */
const backArrow = html`<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M15 18l-6-6 6-6" /></svg>`;

function tone(text: string): string {
  let h = 0;
  for (const c of text) h = (h * 31 + c.charCodeAt(0)) >>> 0;
  return TONES[h % TONES.length]!;
}


function lang(): string {
  return document.documentElement.lang || "en";
}

function hm(ms: number): string {
  return new Intl.DateTimeFormat(lang(), { hour: "2-digit", minute: "2-digit", hourCycle: "h23" }).format(new Date(ms));
}

/** The focused element, inside shadow roots too. */
function deepFocus(): HTMLElement | null {
  let a = document.activeElement;
  while (a?.shadowRoot?.activeElement) a = a.shadowRoot.activeElement;
  return a instanceof HTMLElement ? a : null;
}

@customElement("ortus-chat-main")
export class OrtusChatMain extends LitElement {
  static override styles = [
    controls,
    css`
      :host {
        display: grid;
        grid-template-columns: 248px minmax(0, 1fr) auto;
        /* One row the screen's height: the feed scrolls, the composer stays in view. */
        grid-template-rows: minmax(0, 1fr);
        font-family: var(--ortus-font);
        block-size: var(--ortus-screen, 100vh);
        color: var(--ortus-text);
      }
      aside.rooms {
        display: flex;
        flex-direction: column;
        gap: 2px;
        padding-block: 18px;
        padding-inline: 10px;
        border-inline-end: 1px solid var(--ortus-line);
        overflow-y: auto;
      }
      .head {
        display: flex;
        align-items: center;
        justify-content: space-between;
        padding-inline: 8px;
        margin-block-end: 12px;
      }
      .head .title {
        margin: 0;
        font-size: 20px;
        font-weight: 600;
      }
      .icon {
        display: grid;
        place-items: center;
        inline-size: 40px;
        block-size: 40px;
        border-radius: 12px;
        border: 1px solid var(--ortus-line-strong);
        background: none;
        color: var(--ortus-text-2);
        cursor: pointer;
        font: inherit;
        transition: background calc(120ms * var(--ortus-motion, 1));
      }
      .icon:hover {
        background: var(--ortus-hover);
      }
      .icon.plain {
        border-color: transparent;
      }
      .icon:disabled {
        opacity: 0.6;
        cursor: default;
      }
      aside.rooms h3 {
        margin-block: 14px 4px;
        padding-inline: 10px;
        font-size: 12px;
        font-weight: 600;
        letter-spacing: 0.06em;
        text-transform: uppercase;
        color: var(--ortus-text-3);
      }
      .room {
        display: flex;
        align-items: center;
        gap: 8px;
        padding: 10px;
        border-radius: 8px;
        border: 0;
        background: none;
        color: var(--ortus-text-2);
        font: inherit;
        font-size: 14px;
        text-align: start;
        cursor: pointer;
      }
      .room:hover {
        background: var(--ortus-hover);
      }
      .room .room-name {
        flex: 1;
        min-inline-size: 0;
        overflow-wrap: anywhere;
      }
      .room[aria-current="true"] {
        background: var(--ortus-current);
        color: var(--ortus-text);
        font-weight: 600;
      }
      .room.unread {
        color: var(--ortus-text);
        font-weight: 700;
      }
      .room .hash {
        color: var(--ortus-text-3);
      }
      .room .badge {
        margin-inline-start: auto;
        min-inline-size: 22px;
        padding-inline: 6px;
        border-radius: 999px;
        background: var(--ortus-accent);
        color: #0a0b10;
        font-size: 12px;
        font-weight: 700;
        text-align: center;
      }
      .avatar {
        display: grid;
        place-items: center;
        flex: none;
        inline-size: 28px;
        block-size: 28px;
        border-radius: 8px;
        color: #0a0b10;
        font-size: 11px;
        font-weight: 700;
      }
      .avatar.big {
        inline-size: 36px;
        block-size: 36px;
        border-radius: 50%;
        font-size: 13px;
      }
      main {
        display: grid;
        grid-template-rows: auto minmax(0, 1fr) auto;
        min-inline-size: 0;
      }
      main > header {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 10px;
        padding-block: 16px;
        padding-inline: 20px;
        border-block-end: 1px solid var(--ortus-line);
      }
      main > header .title {
        flex: 1 1 200px;
        min-inline-size: 0;
      }
      main > header h1 {
        margin: 0;
        font-size: 17px;
        font-weight: 600;
        overflow-wrap: anywhere;
      }
      main > header .sub {
        margin: 0;
        font-size: 13px;
        color: var(--ortus-text-3);
        overflow-wrap: anywhere;
      }
      main > header .tools {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 8px;
      }
      .label {
        padding-block: 3px;
        padding-inline: 8px;
        border-radius: 6px;
        font-family: var(--ortus-mono, monospace);
        font-size: 12px;
        background: color-mix(in srgb, var(--ortus-orange) 18%, transparent);
        color: var(--ortus-orange);
      }
      .muted {
        color: var(--ortus-text-3);
        font-size: 14px;
      }
      .alert-chip {
        padding-block: 2px;
        padding-inline: 8px;
        margin-inline-end: 6px;
        border-radius: 6px;
        font-size: 12px;
        font-weight: 600;
        background: rgb(255 122 110 / 0.15);
        color: #ff9a92;
      }
      .shared {
        color: var(--ortus-teal);
        font-size: 14px;
      }
      .shared code {
        font-family: var(--ortus-mono, monospace);
        font-size: 12px;
        color: var(--ortus-text-3);
        user-select: all;
      }
      main > header a.button {
        text-decoration: none;
      }
      .e2e {
        display: inline-flex;
        align-items: center;
        gap: 4px;
        color: var(--ortus-lime);
      }
      .unverified {
        border: 0;
        background: none;
        padding: 0;
        color: var(--ortus-amber, #f5a35b);
        font: inherit;
        font-size: 14px;
        cursor: pointer;
        text-decoration: underline;
      }
      .qr {
        display: block;
        width: min(280px, 100%);
        height: auto;
        margin: 8px auto;
        border-radius: 8px;
      }
      .scan {
        display: block;
        width: min(320px, 100%);
        aspect-ratio: 4 / 3;
        margin: 8px auto;
        border-radius: 8px;
        background: #000;
        object-fit: cover;
      }
      .verify-head {
        display: flex;
        align-items: center;
        gap: 12px;
      }
      .shield {
        display: grid;
        place-items: center;
        flex: none;
        inline-size: 44px;
        block-size: 44px;
        border-radius: 12px;
        background: color-mix(in srgb, var(--ortus-lime) 12%, transparent);
        color: var(--ortus-lime);
      }
      .shield svg {
        inline-size: 20px;
        block-size: 20px;
      }
      dialog.verify .lead {
        margin: 0;
        font-size: 15px;
        line-height: 1.5;
        color: var(--ortus-text);
      }
      .devices {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 8px;
        margin: 0;
        font-size: 13px;
        color: var(--ortus-text-3);
      }
      .device {
        padding-block: 6px;
        padding-inline: 10px;
        border-radius: 8px;
        border: 1px solid var(--ortus-line);
        background: var(--ortus-surface);
        overflow-wrap: anywhere;
      }
      ol.sas {
        display: grid;
        grid-template-columns: repeat(4, minmax(0, 1fr));
        gap: 8px;
        margin: 0;
        padding: 0;
        list-style: none;
      }
      ol.sas li {
        display: grid;
        justify-items: center;
        gap: 2px;
        padding-block: 12px;
        padding-inline: 8px;
        border-radius: 12px;
        border: 1px solid var(--ortus-line-strong);
        background: var(--ortus-surface);
        text-align: center;
      }
      ol.sas .n {
        font-size: 11px;
        color: var(--ortus-text-3);
      }
      ol.sas .glyph {
        font-size: 30px;
        line-height: 1.2;
      }
      ol.sas .word {
        font-size: 15px;
        font-weight: 600;
        overflow-wrap: anywhere;
      }
      .never {
        margin: 0;
        font-size: 13px;
        color: var(--ortus-text-3);
      }
      .button.mismatch {
        border-color: color-mix(in srgb, var(--ortus-red) 50%, transparent);
        color: var(--ortus-red);
      }
      .button.match {
        border-color: transparent;
        background: var(--ortus-lime);
        color: var(--ortus-bg);
      }
      .recovery-key {
        display: block;
        padding: 12px;
        border-radius: 10px;
        background: var(--ortus-surface-2, rgb(255 255 255 / 0.06));
        font-family: ui-monospace, monospace;
        font-size: 15px;
        word-spacing: 6px;
        user-select: all;
      }
      .feed {
        display: flex;
        flex-direction: column;
        gap: 6px;
        padding-block: 18px;
        padding-inline: 20px;
        overflow-y: auto;
      }
      .msg {
        position: relative;
        display: grid;
        grid-template-columns: 36px minmax(0, 1fr);
        gap: 12px;
        padding-block: 10px;
        padding-inline: 8px;
        border-radius: 12px;
      }
      .msg:hover,
      .msg:focus-within {
        background: var(--ortus-surface);
      }
      .who {
        display: flex;
        gap: 8px;
        align-items: baseline;
      }
      textarea {
        font: inherit;
      }
      input[type="checkbox"] {
        flex: none;
        inline-size: 18px;
        block-size: 18px;
        margin: 0;
        padding: 0;
        accent-color: var(--ortus-accent);
      }
      .msg .who strong {
        font-size: 14px;
      }
      .who .muted {
        font-size: 13px;
      }
      .msg p {
        margin-block: 4px 0;
        font-size: 15px;
        line-height: 1.5;
        white-space: pre-wrap;
        overflow-wrap: anywhere;
      }
      .msg p.gone {
        color: var(--ortus-text-3);
        font-style: italic;
      }
      .msg p.from-backup {
        font-size: 13px;
      }
      .unchecked {
        color: var(--ortus-amber, #f5a35b);
        font-size: 14px;
      }
      .mention {
        color: var(--ortus-accent);
        font-weight: 600;
      }
      .actions {
        position: absolute;
        inset-block-start: -14px;
        inset-inline-end: 12px;
        display: none;
        gap: 2px;
        padding: 4px;
        border-radius: 10px;
        border: 1px solid var(--ortus-line-strong);
        background: var(--ortus-surface-2);
      }
      .msg:hover .actions,
      .msg:focus-within .actions {
        display: flex;
      }
      .actions button {
        border: 0;
        background: none;
        color: var(--ortus-text-2);
        font: inherit;
        font-size: 13px;
        padding-block: 4px;
        padding-inline: 8px;
        border-radius: 6px;
        cursor: pointer;
      }
      .actions button:hover {
        background: var(--ortus-hover);
      }
      .reactions {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 6px;
        margin-block-start: 8px;
      }
      .reactions button {
        min-block-size: 32px;
        padding-block: 0;
        padding-inline: 10px;
        border-radius: 16px;
        border: 1px solid var(--ortus-line-strong);
        background: none;
        color: var(--ortus-text-2);
        font: inherit;
        font-size: 13px;
        font-weight: 500;
        cursor: pointer;
      }
      .reactions button.mine {
        border-color: var(--ortus-line-input);
        background: var(--ortus-accent-soft);
        color: var(--ortus-text);
      }
      .reactions .replies,
      .reactions .replies.mine {
        border: 0;
        background: none;
        padding-inline: 4px;
        color: var(--ortus-accent);
      }
      .reactions .replies:hover {
        text-decoration: underline;
      }
      a.image {
        display: grid;
        inline-size: min(420px, 100%);
        margin-block-start: 8px;
        border-radius: 12px;
        border: 1px solid var(--ortus-line-strong);
        background: var(--ortus-surface-raised);
        overflow: hidden;
        color: var(--ortus-text-2);
        text-decoration: none;
      }
      a.image img {
        display: block;
        inline-size: 100%;
        block-size: 200px;
        object-fit: cover;
      }
      a.image .caption {
        padding-block: 8px;
        padding-inline: 12px;
        font-size: 12px;
        overflow-wrap: anywhere;
      }
      .file {
        display: inline-flex;
        gap: 12px;
        align-items: center;
        margin-block-start: 8px;
        padding: 10px;
        padding-inline-end: 18px;
        border-radius: 12px;
        border: 1px solid var(--ortus-line-strong);
        color: var(--ortus-text);
        text-decoration: none;
      }
      .file i {
        display: grid;
        place-items: center;
        inline-size: 36px;
        block-size: 36px;
        border-radius: 8px;
        background: color-mix(in srgb, var(--ortus-teal) 18%, transparent);
        color: var(--ortus-teal);
        font-style: normal;
        font-size: 11px;
        font-weight: 700;
      }
      .day {
        display: flex;
        align-items: center;
        gap: 12px;
        margin-block: 8px;
        color: var(--ortus-text-3);
        font-size: 13px;
      }
      .day::before,
      .day::after {
        content: "";
        flex: 1;
        border-block-start: 1px solid var(--ortus-line);
      }
      form.compose {
        display: flex;
        align-items: center;
        gap: 8px;
        margin-block: 0 20px;
        margin-inline: 20px;
        padding: 8px;
        border-radius: 14px;
        border: 1px solid var(--ortus-line-strong);
        background: var(--ortus-surface);
      }
      form.compose textarea {
        flex: 1;
        min-inline-size: 0;
        max-block-size: 160px;
        padding-block: 10px;
        border: 0;
        background: none;
        color: var(--ortus-text);
        font: inherit;
        font-size: 15px;
        resize: none;
        outline: none;
        field-sizing: content;
      }
      form.compose .send {
        inline-size: 44px;
        block-size: 44px;
        border: 0;
        background: var(--ortus-accent);
        color: var(--ortus-bg);
      }
      input.picker {
        position: absolute;
        inline-size: 1px;
        block-size: 1px;
        overflow: hidden;
        clip-path: inset(50%);
        opacity: 0;
      }
      .uploading,
      .compose-error {
        margin-block: -12px 12px;
        margin-inline: 24px;
        font-size: 13px;
      }
      .compose:focus-within {
        outline: 2px solid var(--ortus-accent, #8c9eff);
        outline-offset: 2px;
      }
      dialog.ask {
        inline-size: min(440px, calc(100vw - 32px));
        padding: 20px;
        border-radius: 16px;
        border: 1px solid var(--ortus-line-strong);
        background: var(--ortus-surface);
        color: var(--ortus-text);
      }
      dialog.ask::backdrop {
        background: rgba(0, 0, 0, 0.6);
      }
      dialog.ask h2 {
        margin: 0 0 12px;
        font-size: 18px;
      }
      dialog.ask textarea {
        inline-size: 100%;
        min-block-size: 96px;
        box-sizing: border-box;
        font: inherit;
      }
      .ask-actions {
        display: flex;
        gap: 8px;
        justify-content: end;
        margin-block-start: 12px;
      }
      .typing {
        min-block-size: 18px;
        margin-inline: 36px;
        color: var(--ortus-text-3);
        font-size: 13px;
      }
      aside.thread {
        display: grid;
        grid-template-rows: auto minmax(0, 1fr) auto;
        inline-size: 320px;
        border-inline-start: 1px solid var(--ortus-line);
      }
      aside.thread header {
        display: flex;
        align-items: center;
        justify-content: space-between;
        padding-block: 16px 8px;
        padding-inline: 18px;
      }
      aside.thread header h2 {
        flex: 1;
        margin: 0;
        font-size: 15px;
        font-weight: 600;
      }
      .thread .list {
        display: grid;
        align-content: start;
        gap: 14px;
        padding-block: 6px 16px;
        padding-inline: 18px;
        overflow-y: auto;
      }
      .thread .excerpt {
        margin: 0;
        font-size: 13px;
        color: var(--ortus-text-3);
        overflow-wrap: anywhere;
      }
      .thread .post strong {
        font-size: 13px;
      }
      .thread .post .who .muted {
        font-size: 13px;
      }
      .thread .post p {
        margin-block: 4px 0;
        font-size: 14px;
        line-height: 1.5;
        white-space: pre-wrap;
        overflow-wrap: anywhere;
      }
      .decision {
        display: grid;
        gap: 6px;
        padding: 16px;
        border-radius: 14px;
        border: 1px solid var(--ortus-line-strong);
        background: color-mix(in srgb, var(--ortus-accent) 8%, transparent);
      }
      .decision small {
        color: var(--ortus-accent);
        font-weight: 600;
      }
      .thread form {
        display: grid;
        gap: 8px;
        padding-block: 8px 16px;
        padding-inline: 18px;
      }
      .thread form textarea {
        box-sizing: border-box;
        inline-size: 100%;
        min-block-size: 44px;
        padding-block: 10px;
        padding-inline: 14px;
        border-radius: 12px;
        border: 1px solid var(--ortus-line-strong);
        background: var(--ortus-surface);
        color: var(--ortus-text);
        font-size: 14px;
        resize: vertical;
      }
      .thread form .row {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        justify-content: space-between;
        gap: 8px;
      }
      .thread form label {
        display: flex;
        gap: 8px;
        align-items: center;
        font-size: 13px;
        color: var(--ortus-text-2);
      }
      .wide {
        inline-size: 100%;
      }
      .empty {
        display: grid;
        place-content: center;
        gap: 12px;
        text-align: center;
        color: var(--ortus-text-3);
      }
      dialog {
        inline-size: min(520px, 94vw);
        padding: 0;
        border-radius: 22px;
        border: 1px solid var(--ortus-line-strong);
        background: var(--ortus-surface);
        color: var(--ortus-text);
      }
      dialog::backdrop {
        background: rgb(5 6 10 / 0.55);
      }
      dialog.glass {
        inline-size: min(560px, calc(100vw - 32px));
        box-sizing: border-box;
        border-radius: 20px;
        border-color: var(--ortus-glass-line);
        background: var(--ortus-glass-strong);
        box-shadow: var(--ortus-glass-shadow);
        backdrop-filter: blur(24px);
      }
      dialog form {
        display: grid;
        gap: 14px;
        padding: 26px;
      }
      dialog.glass form {
        gap: 16px;
        padding: 18px;
      }
      dialog.verify form {
        gap: 18px;
        padding: 24px;
      }
      dialog h2 {
        margin: 0;
        font-size: 20px;
      }
      dialog.glass h2 {
        font-size: 17px;
        font-weight: 600;
      }
      dialog.verify h2 {
        font-size: 18px;
      }
      .row.end {
        display: flex;
        flex-wrap: wrap;
        justify-content: flex-end;
        gap: 10px;
      }
      .dialog-head {
        display: flex;
        align-items: center;
        gap: 8px;
        padding-block: 16px 0;
        padding-inline: 18px;
      }
      .dialog-head h2 {
        flex: 1;
      }
      .quiet {
        color: var(--ortus-text-3);
        font-weight: 400;
      }
      .tabs {
        display: flex;
        gap: 4px;
        margin-block: 12px 0;
        margin-inline: 18px;
        padding: 3px;
        border-radius: 10px;
        border: 1px solid var(--ortus-line);
        background: var(--ortus-surface);
      }
      .tabs [role="tab"] {
        flex: 1;
        block-size: 38px;
        border: 0;
        border-radius: 8px;
        background: none;
        color: var(--ortus-text-3);
        font: inherit;
        font-size: 14px;
        font-weight: 500;
        cursor: pointer;
      }
      .tabs [role="tab"][aria-selected="true"] {
        background: var(--ortus-hover);
        color: var(--ortus-text);
        font-weight: 600;
      }
      .tabs [role="tab"]:focus-visible {
        outline: 2px solid var(--ortus-accent);
        outline-offset: 1px;
      }
      dialog .field,
      dialog label.field {
        display: grid;
        gap: 6px;
        margin: 0;
        font-size: 13px;
        color: var(--ortus-text-2);
      }
      dialog .field > label {
        margin: 0;
      }
      dialog.glass .input,
      dialog.glass input.input {
        background: var(--ortus-field);
      }
      fieldset.join {
        display: grid;
        gap: 8px;
        margin: 0;
        padding: 0;
        border: 0;
      }
      fieldset.join legend {
        margin-block-end: 6px;
        padding: 0;
        font-size: 13px;
        color: var(--ortus-text-2);
      }
      dialog label.choice {
        display: flex;
        align-items: flex-start;
        gap: 10px;
        margin: 0;
        padding: 12px;
        border-radius: 12px;
        border: 1px solid var(--ortus-line-strong);
        color: var(--ortus-text);
        cursor: pointer;
      }
      dialog label.choice:has(input:checked) {
        border-color: var(--ortus-accent);
        background: color-mix(in srgb, var(--ortus-accent) 8%, transparent);
      }
      label.choice input {
        margin-block-start: 2px;
      }
      .choice-title {
        display: block;
        font-size: 14px;
        font-weight: 500;
      }
      .choice-note {
        display: block;
        font-size: 13px;
        color: var(--ortus-text-3);
      }
      dialog label.check {
        display: flex;
        align-items: center;
        gap: 10px;
        margin: 0;
        font-size: 14px;
        color: var(--ortus-text);
      }
      .chips {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 6px;
        box-sizing: border-box;
        min-block-size: 44px;
        padding-block: 6px;
        padding-inline: 8px;
        border-radius: 10px;
        border: 1px solid var(--ortus-line-input);
        background: var(--ortus-field);
      }
      .chips:focus-within {
        outline: 2px solid var(--ortus-accent);
        outline-offset: 2px;
      }
      .chip {
        display: inline-flex;
        align-items: center;
        gap: 4px;
        block-size: 30px;
        padding-inline: 10px 4px;
        border-radius: 15px;
        background: var(--ortus-surface-raised);
        color: var(--ortus-text);
        font-size: 13px;
      }
      .chip button {
        display: grid;
        place-items: center;
        inline-size: 24px;
        block-size: 24px;
        padding: 0;
        border: 0;
        border-radius: 50%;
        background: none;
        color: var(--ortus-text-2);
        font: inherit;
        cursor: pointer;
      }
      .chip button:hover {
        background: var(--ortus-hover);
      }
      .chips input.people {
        flex: 1;
        min-inline-size: 120px;
        block-size: 30px;
        padding: 0;
        border: 0;
        background: none;
        outline: none;
        font-size: 14px;
      }
      .chips input.people:focus-visible {
        outline: none;
      }
      dialog ul.suggestions {
        gap: 2px;
        padding: 4px;
        border-radius: 10px;
        border: 1px solid var(--ortus-line-strong);
        background: var(--ortus-surface-raised);
      }
      ul.suggestions[hidden] {
        display: none;
      }
      ul.suggestions li {
        display: flex;
        flex-wrap: wrap;
        gap: 6px;
        align-items: baseline;
        min-block-size: 24px;
        padding-block: 8px;
        padding-inline: 10px;
        border-radius: 8px;
        font-size: 14px;
        cursor: pointer;
      }
      ul.suggestions li[aria-selected="true"],
      ul.suggestions li:hover {
        background: var(--ortus-hover);
      }
      dialog.details {
        margin-block: 0;
        margin-inline: auto 0;
        inline-size: min(380px, 100vw);
        block-size: 100%;
        max-block-size: 100%;
        border-radius: 0;
        border-block: 0;
        border-inline-end: 0;
      }
      .details-body {
        display: grid;
        gap: 20px;
        padding: 18px;
      }
      .details-body section {
        display: grid;
        gap: 8px;
      }
      .details-body h3 {
        margin: 0;
        font-size: 13px;
        font-weight: 600;
        color: var(--ortus-text-2);
      }
      .details-body p {
        margin: 0;
        font-size: 14px;
      }
      dialog.details form.topic,
      dialog.details form.invite {
        display: flex;
        flex-wrap: wrap;
        align-items: end;
        gap: 8px;
        padding: 0;
      }
      form.topic .input {
        flex: 1 1 180px;
      }
      form.invite label {
        flex: 1 1 180px;
        margin: 0;
      }
      dialog ul.people-list {
        gap: 4px;
        max-block-size: 320px;
      }
      ul.people-list li {
        display: flex;
        align-items: center;
        gap: 10px;
        min-block-size: 36px;
        font-size: 14px;
      }
      ul.people-list .who-name {
        flex: 1;
        min-inline-size: 0;
        overflow-wrap: anywhere;
      }
      .button.danger-line {
        justify-self: start;
        border-color: color-mix(in srgb, var(--ortus-red) 50%, transparent);
        color: var(--ortus-red);
      }
      dialog label {
        display: grid;
        gap: 6px;
        font-size: 13px;
        color: var(--ortus-text-2);
      }
      dialog ul {
        display: grid;
        gap: 6px;
        margin: 0;
        padding: 0;
        list-style: none;
        max-block-size: 300px;
        overflow-y: auto;
      }
      .error {
        margin: 0;
        color: var(--ortus-red);
        font-size: 14px;
      }
      .back {
        display: none;
      }
      .back svg:dir(rtl) {
        transform: scaleX(-1);
      }
      /* A phone-sized screen: one pane at a time, the room list first; a
         room replaces it (with a back button), a thread replaces the room. */
      @media (max-width: 720px) {
        :host {
          grid-template-columns: minmax(0, 1fr);
        }
        :host([detail]) aside.rooms,
        :host([threaded]) main,
        :host(:not([detail])) main,
        :host(:not([detail])) aside.thread {
          display: none;
        }
        .back {
          display: grid;
          flex: none;
        }
        .icon {
          inline-size: 44px;
          block-size: 44px;
        }
        .button {
          block-size: 44px;
        }
        .room {
          min-block-size: 44px;
        }
        main > header {
          gap: 8px;
          padding-block: 10px;
          padding-inline: 12px;
        }
        main > header .title {
          flex: 1 1 0;
        }
        .reactions button,
        .chip button,
        .tabs [role="tab"],
        ul.suggestions li {
          min-block-size: 44px;
        }
        .chip {
          block-size: auto;
          min-block-size: 44px;
          border-radius: 22px;
        }
        .chip button {
          inline-size: 44px;
          block-size: 44px;
        }
        ol.sas {
          grid-template-columns: repeat(3, minmax(0, 1fr));
        }
        .feed {
          padding-inline: 8px;
        }
        .avatar.big {
          inline-size: 32px;
          block-size: 32px;
        }
        .msg {
          grid-template-columns: 32px minmax(0, 1fr);
          gap: 10px;
        }
        /* A tapped message shows its actions under it, not over the one above. */
        .actions {
          position: static;
          grid-column: 2;
          flex-wrap: wrap;
        }
        .actions button {
          min-block-size: 44px;
          min-inline-size: 44px;
        }
        form.compose {
          margin-block: 0 12px;
          margin-inline: 12px;
          padding: 4px;
        }
        .typing,
        .label {
          margin-inline: 16px;
        }
        aside.thread {
          inline-size: auto;
          border-inline-start: 0;
        }
        aside.thread header {
          justify-content: start;
          gap: 12px;
          padding-block: 10px;
          padding-inline: 12px;
        }
        aside.thread .close {
          display: none;
        }
      }
    `,
  ];

  private readonly localize = new LocalizeController(this);
  @state() private rooms: RoomItem[] = [];
  @state() private people: Record<string, Person> = {};
  @state() private me = "";
  @state() private current: string | null = null;
  @state() private members: Member[] = [];
  @state() private messages: Message[] = [];
  @state() private thread: string | null = null;
  @state() private threadMessages: Message[] = [];
  @state() private typing: Record<string, string[]> = {};
  @state() private error = "";
  /** Why the rooms could not be loaded (shown only while none are on screen). */
  @state() private roomsFailed = "";
  /** The new-conversation dialog, on its New room or Direct message tab. */
  @state() private creating: "room" | "direct" | null = null;
  /** A new room is private (only people invited), or open to everyone here. */
  @state() private newPrivate = true;
  /** The people picked in it, the suggestions for what is typed, and the one marked. */
  @state() private picks: Pick[] = [];
  @state() private suggestions: Pick[] = [];
  @state() private suggested = -1;
  private suggestTimer = 0;
  /** Whether the policy allows end-to-end rooms (the dialog offers them only then). */
  @state() private encryptedAllowed = false;
  /** The organisation's name ("Everyone at …"). */
  @state() private orgName = "";
  /** The Room details panel. */
  @state() private detailsOpen = false;
  /** A file going up into Drive (its name), and what is known of files shown. */
  @state() private uploading = "";
  @state() private fileInfo: Record<string, { size?: number; noThumb?: boolean }> = {};
  private described = new Set<string>();
  /** When the other device in a verification was added (from the server, when it says). */
  @state() private otherAdded: { id: string; at: number } | null = null;
  @state() private directory: RoomItem[] | null = null;
  @state() private taskFor: Message | null = null;
  @state() private projects: { id: string; name: string }[] = [];
  @state() private taskMade = "";
  @state() private files: { id: string; name: string; mime: string; kind?: string }[] | null = null;
  @state() private tasksInstalled = false;
  /** Whether this installation federates (Matrix). */
  @state() private federation = false;
  /** On a phone: the open room (or its thread) instead of the room list. */
  @state() private detail = false;
  /** Whether calls are installed, and how many are in the open room's call. */
  @state() private callsInstalled = false;
  @state() private inCall = 0;
  /** End-to-end trust: devices in the open sealed room nobody vouched for, and recovery. */
  @state() private unverified: { user: string; device: string }[] = [];
  /** The sealer's count of confirmed backup sessions when messages were last opened. */
  private confirmedSeen = 0;
  /** The open sealed room's devices could not be checked. */
  @state() private devicesUnchecked = false;
  @state() private recovery: RecoveryState | null = null;
  @state() private recoveryOpen = false;
  @state() private recoveryKey = "";
  @state() private recoveryNote = "";
  @state() private recoveryBusy = false;
  /** The organisation's escrow as set-up will use it, shown before the person confirms. */
  @state() private escrow: EscrowInfo | null = null;
  /** The escrow is being read: set-up waits for what it will show. */
  @state() private escrowLoading = false;
  /** The verification on screen (by emoji), and the list of who is not vouched for. */
  @state() private verification: VerificationView | null = null;
  @state() private unverifiedOpen = false;
  private verifier = 0;
  /** The camera, while the other device's code is scanned (its tracks always stopped after). */
  @state() private scanning = "";
  @state() private scanNote = "";
  private stream: MediaStream | null = null;
  private scanTimer = 0;
  /** End-to-end rooms on this browser. */
  private sealer: Sealer | null = null;
  private events: EventSource | null = null;
  private lastTyping = 0;

  private started = false;

  override connectedCallback(): void {
    super.connectedCallback();
    // The shell may move the element: it carries on as it was.
    if (this.started) {
      if (!this.events) this.listen();
      return;
    }
    this.started = true;
    void this.start();
  }

  override disconnectedCallback(): void {
    super.disconnectedCallback();
    // Only a real departure closes the stream.
    window.setTimeout(() => {
      if (this.isConnected) return;
      this.events?.close();
      this.events = null;
      window.clearInterval(this.poller);
      this.poller = 0;
      window.clearInterval(this.verifier);
      this.verifier = 0;
      this.stopScan();
    }, 0);
  }

  private async start(): Promise<void> {
    await this.openFirst();
    call<{ federation?: boolean; encryptedRooms?: boolean }>("GET", "/chat/policy")
      .then((r) => {
        this.federation = !!r.federation;
        this.encryptedAllowed = !!r.encryptedRooms;
        // This device's key, so members can give it room keys.
        if (r.encryptedRooms || this.rooms.some((x) => x.encrypted)) void this.sealer?.ready().catch(() => undefined);
      })
      .catch(() => undefined);
    call<{ name?: string }>("GET", "/site")
      .then((r) => (this.orgName = r.name ?? ""))
      .catch(() => undefined);
    call<{ apps: { id: string }[] }>("GET", "/apps")
      .then((r) => {
        this.tasksInstalled = r.apps.some((a) => a.id === "tasks");
        this.callsInstalled = r.apps.some((a) => a.id === "calls");
        if (this.callsInstalled && this.current) void this.loadCall(this.current);
      })
      .catch(() => undefined);
    this.listen();
  }

  private poller = 0;

  private listen(): void {
    // Besides the stream, a look every few seconds: nothing is missed
    // even when a proxy or a network holds the stream back.
    if (!this.poller) {
      this.poller = window.setInterval(() => void this.poll(), 4000);
    }
    if (!this.isConnected || this.events) return;
    this.events = new EventSource("/api/v1/chat/events");
    // After a break the stream starts afresh: read again what may have
    // been missed in between.
    let opened = false;
    this.events.addEventListener("open", () => {
      if (opened) void this.catchUp();
      opened = true;
    });
    this.events.addEventListener("event", (e) => void this.onEvent(JSON.parse((e as MessageEvent).data)));
    this.events.addEventListener("room", (e) => {
      const m = JSON.parse((e as MessageEvent).data) as { room: string };
      // The open room itself may have moved on meanwhile.
      if (m.room === this.current) void this.catchUp();
      else void this.loadRooms();
    });
    this.events.addEventListener("typing", (e) => {
      const m = JSON.parse((e as MessageEvent).data) as { room: string; who: string[] };
      this.typing = { ...this.typing, [m.room]: m.who };
    });
  }

  private async onEvent(m: { room: string; seq: number; id: string; kind: string; thread: string | null; about: string | null }): Promise<void> {
    if (m.room !== this.current) {
      await this.loadRooms();
      return;
    }
    this.shown = Math.max(this.shown, m.seq);
    if (m.kind === "m.room.message") {
      const fetched = await call<Message>("GET", `/chat/messages/${encodeURIComponent(m.id)}`).catch(() => null);
      if (!fetched) return;
      const [one] = await this.reveal([fetched]);
      if (!one) return;
      if (!one.thread && !this.messages.some((x) => x.id === one.id)) this.messages = [...this.messages, one];
      if (one.thread) {
        if (this.thread === one.thread && !this.threadMessages.some((x) => x.id === one.id)) this.threadMessages = [...this.threadMessages, one];
        await this.refresh(one.thread);
      }
      this.markRead(m.seq);
    } else if (m.kind === "m.room.member") {
      // Someone joined, left or was invited.
      const info = await call<{ members: Member[]; people: Record<string, Person> }>("GET", `/chat/rooms/${encodeURIComponent(m.room)}`).catch(() => null);
      if (info) {
        this.members = info.members;
        this.people = { ...this.people, ...info.people };
        // A new member's devices get the room key; a key may have come.
        if (this.room()?.encrypted) await this.syncKeys(m.room);
      }
    } else if (m.kind === "ortus.call") {
      // A call started or ended in this room.
      await this.loadCall(m.room);
    } else if (m.about) {
      await this.refresh(m.about);
    }
  }

  private async loadCall(room: string): Promise<void> {
    if (!this.callsInstalled) return;
    const r = await call<{ call: { sessions: unknown[] } | null }>("GET", `/calls/rooms/${encodeURIComponent(room)}`).catch(() => null);
    if (room === this.current) this.inCall = r?.call?.sessions.length ?? 0;
  }

  /** Loads of a room's messages: only the newest is shown. */
  private loads = 0;

  private async loadMessages(room: string): Promise<void> {
    const n = ++this.loads;
    const list = await call<{ messages: Message[]; people: Record<string, Person> }>("GET", `/chat/rooms/${encodeURIComponent(room)}/messages`).catch(() => null);
    if (!list || n !== this.loads || room !== this.current) return;
    const messages = await this.reveal(list.messages);
    if (n !== this.loads || room !== this.current) return;
    this.people = { ...this.people, ...list.people };
    this.messages = messages;
  }

  /** The room's last event this screen has taken in. */
  private shown = 0;

  private async poll(): Promise<void> {
    if (!this.isConnected) return;
    // A list that never loaded: the rooms and the room to open, as at the start.
    if (this.roomsFailed) await this.openFirst();
    else await this.loadRooms().catch(() => undefined);
    const now = this.room()?.lastSeq ?? 0;
    if (this.current && now > this.shown) await this.catchUp();
    if (this.current && this.room()?.encrypted && this.room()?.state === "join") {
      // Members' new devices get the room key from this one; this one may
      // have been given it meanwhile.
      await this.syncKeys(this.current);
      // Locked ones may open now; ones from the backup may be confirmed.
      if (this.messages.some((m) => m.locked) || (this.messages.some((m) => m.fromBackup) && (this.sealer?.confirmed ?? 0) !== this.confirmedSeen)) await this.loadMessages(this.current);
    }
  }

  private async catchUp(): Promise<void> {
    await this.loadRooms();
    const room = this.current;
    if (!room) return;
    this.shown = Math.max(this.shown, this.room()?.lastSeq ?? 0);
    await this.loadMessages(room);
    if (this.thread) await this.openThread(this.thread);
  }

  /** One message again (after a reply, an edit, a reaction). */
  private async refresh(id: string): Promise<void> {
    const fetched = await call<Message>("GET", `/chat/messages/${encodeURIComponent(id)}`).catch(() => null);
    if (!fetched) return;
    const [one] = await this.reveal([fetched]);
    if (!one) return;
    this.messages = this.messages.map((x) => (x.id === id ? one : x));
    this.threadMessages = this.threadMessages.map((x) => (x.id === id ? one : x));
  }

  /** The rooms, then the room the address names (or the first one joined). */
  private async openFirst(): Promise<void> {
    try {
      await this.loadRooms();
    } catch {
      return;
    }
    const p = new URLSearchParams(location.search);
    const room = p.get("room") ?? this.rooms.find((r) => r.state === "join")?.id ?? null;
    // On a phone the list comes first, unless the address names a room.
    if (room) await this.open(room, p.get("thread") ?? undefined, p.has("room"));
  }

  private async loadRooms(): Promise<void> {
    let r: { rooms: RoomItem[]; people: Record<string, Person>; me: string };
    try {
      r = await call<{ rooms: RoomItem[]; people: Record<string, Person>; me: string }>("GET", "/chat/rooms");
    } catch (err) {
      // Rooms already on screen stay; a list never loaded says it failed,
      // so a failure never looks like having no rooms.
      if (!this.rooms.length) this.roomsFailed = t(this.localize, "roomsFailed");
      throw err;
    }
    this.roomsFailed = "";
    this.rooms = r.rooms;
    this.people = { ...this.people, ...r.people };
    if (r.me !== this.me || !this.sealer) {
      this.sealer = new Sealer(r.me);
      this.sealer.onVerification = (v) => {
        this.verification = v;
        if (v.state === "emoji") void this.loadOtherDevice(v);
        // The camera only while their code can still be scanned.
        if (this.scanning && (v.id !== this.scanning || (v.state !== "qr" && v.state !== "ready"))) this.stopScan();
        if (v.state === "done" && this.current) void this.syncKeys(this.current);
      };
      // Verification requests come to this device as to-device messages.
      window.clearInterval(this.verifier);
      this.verifier = window.setInterval(() => void this.sealer?.pollVerifications().catch(() => undefined), 3000);
    }
    this.me = r.me;
  }

  private room(): RoomItem | undefined {
    return this.rooms.find((r) => r.id === this.current);
  }

  private async open(id: string, thread?: string, show = true): Promise<void> {
    this.error = "";
    if (id !== this.current) this.detailsOpen = false;
    this.current = id;
    this.detail = show;
    this.inCall = 0;
    void this.loadCall(id);
    this.thread = null;
    const url = new URL(location.href);
    url.searchParams.set("room", id);
    url.searchParams.delete("thread");
    url.searchParams.delete("message");
    history.replaceState(null, "", url);
    const [info] = await Promise.all([
      call<{ members: Member[]; people: Record<string, Person>; state: string }>("GET", `/chat/rooms/${encodeURIComponent(id)}`).catch(() => null),
      this.loadMessages(id),
    ]);
    if (!info) {
      // Invited to a private room: it opens once joined.
      this.members = [];
      this.messages = [];
      return;
    }
    this.members = info.members;
    this.people = { ...this.people, ...info.people };
    if (this.room()?.encrypted && this.room()?.state === "join") {
      await this.syncKeys(id);
      await this.loadMessages(id);
    }
    this.shown = this.room()?.lastSeq ?? 0;
    if (thread) await this.openThread(thread);
    const last = this.room()?.lastSeq;
    if (last) this.markRead(last);
    await this.updateComplete;
    this.scrollDown();
  }

  private scrollDown(): void {
    const feed = this.renderRoot.querySelector(".feed");
    if (feed) feed.scrollTop = feed.scrollHeight;
  }

  private markRead(seq: number): void {
    const room = this.current;
    if (!room || this.room()?.state !== "join") return;
    void call("POST", `/chat/rooms/${encodeURIComponent(room)}/read`, { seq })
      .then(() => (this.rooms = this.rooms.map((r) => (r.id === room ? { ...r, unread: 0, lastSeq: Math.max(r.lastSeq, seq) } : r))))
      .catch(() => undefined);
  }

  /** Room keys for this device, and for members' devices that lack them. */
  private async syncKeys(room: string): Promise<void> {
    const roomId = this.rooms.find((r) => r.id === room)?.roomId;
    if (!roomId) return;
    void this.sealer?.pin(room).catch(() => undefined);
    await this.sealer?.sync(room, roomId).catch(() => undefined);
    if (this.current === room && this.sealer) {
      // Not knowing is said, never taken as nobody unverified.
      try {
        this.unverified = await this.sealer.unverified(room);
        this.devicesUnchecked = false;
      } catch {
        this.unverified = [];
        this.devicesUnchecked = true;
      }
      this.recovery = await this.sealer.recoveryState().catch(() => null);
    }
  }

  /** Set-up's refusals of the escrow, in the person's language. */
  private escrowError(e: unknown): string {
    const message = e instanceof Error ? e.message : String(e);
    if (message === ESCROW_UNSIGNED) return t(this.localize, "recoveryEscrowUnsigned");
    if (message === ESCROW_NOT_ACCEPTED) return t(this.localize, "recoveryEscrowNotShown");
    return message;
  }

  private async openRecovery(): Promise<void> {
    this.recoveryOpen = true;
    await this.loadEscrow();
  }

  /** The escrow to show before set-up (none, or why set-up would be refused). */
  private async loadEscrow(): Promise<void> {
    this.escrow = null;
    if (!this.sealer || this.recovery?.set) return;
    this.escrowLoading = true;
    try {
      this.escrow = await this.sealer.escrowInfo();
    } catch (e) {
      this.recoveryNote = this.escrowError(e);
    } finally {
      this.escrowLoading = false;
    }
  }

  private async setUpRecovery(): Promise<void> {
    if (!this.sealer) return;
    this.recoveryBusy = true;
    this.recoveryNote = "";
    try {
      this.recoveryKey = await this.sealer.setUpRecovery(this.escrow?.key);
      this.recovery = await this.sealer.recoveryState();
    } catch (e) {
      this.recoveryNote = e instanceof ApiError ? e.message : this.escrowError(e);
      // The escrow changed meanwhile: show the one set-up would use now.
      if (e instanceof Error && e.message === ESCROW_NOT_ACCEPTED) {
        const note = this.recoveryNote;
        await this.loadEscrow();
        this.recoveryNote = note;
      }
    } finally {
      this.recoveryBusy = false;
    }
  }

  private escrowLines() {
    const e = this.escrow;
    if (!e) return nothing;
    const status = t(this.localize, e.signerStatus === "you" ? "escrowSignerYou" : e.signerStatus === "verified" ? "escrowSignerVerified" : "escrowSignerUnverified");
    const name = e.signer === this.me ? t(this.localize, "escrowSignerYou") : (this.people[e.signer]?.name ?? e.signer);
    return html`<p data-testid="recovery-escrow">${t(this.localize, "recoveryEscrowInfo", { fingerprint: e.fingerprint, name, status })}</p>
      ${e.changed ? html`<p class="note" role="alert">${t(this.localize, "recoveryEscrowChanged")}</p>` : nothing}`;
  }

  private async recoverWithKey(e: Event): Promise<void> {
    e.preventDefault();
    if (!this.sealer) return;
    const typed = ((e.target as HTMLFormElement).elements.namedItem("recoveryKey") as HTMLInputElement).value;
    this.recoveryBusy = true;
    this.recoveryNote = "";
    try {
      const count = await this.sealer.recover(typed);
      this.recoveryNote = count === null ? t(this.localize, "recoveryWrong") : t(this.localize, "recoveryRestored", { count });
      this.recovery = await this.sealer.recoveryState();
      if (count !== null && this.current) await this.loadMessages(this.current);
    } catch (err) {
      this.recoveryNote = err instanceof ApiError ? err.message : String(err);
    } finally {
      this.recoveryBusy = false;
    }
  }

  /**
   * Scans the other device's code: the back camera, a frame every 150 ms
   * (at most 800 pixels a side) read by qrscan.ts, until a code of this
   * verification is taken, or the dialog moves on or closes.
   */
  private async startScan(id: string): Promise<void> {
    this.stopScan();
    this.scanNote = "";
    let stream: MediaStream;
    try {
      stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" }, audio: false });
    } catch (e) {
      this.scanNote = t(this.localize, (e as { name?: string })?.name === "NotAllowedError" ? "verifyCameraRefused" : "verifyCameraFailed");
      return;
    }
    const v = this.verification;
    if (!v || v.id !== id || (v.state !== "qr" && v.state !== "ready")) {
      stream.getTracks().forEach((track) => track.stop());
      return;
    }
    this.stream = stream;
    this.scanning = id;
    await this.updateComplete;
    const video = this.renderRoot.querySelector<HTMLVideoElement>("video.scan");
    if (!video || this.stream !== stream) return this.stopScan();
    video.srcObject = stream;
    await video.play().catch(() => undefined);
    const canvas = document.createElement("canvas");
    const context = canvas.getContext("2d", { willReadFrequently: true });
    const tick = async (): Promise<void> => {
      this.scanTimer = 0;
      if (this.stream !== stream) return;
      if (context && video.readyState >= 2 && video.videoWidth > 0) {
        const scale = Math.min(1, 800 / Math.max(video.videoWidth, video.videoHeight));
        canvas.width = Math.round(video.videoWidth * scale);
        canvas.height = Math.round(video.videoHeight * scale);
        context.drawImage(video, 0, 0, canvas.width, canvas.height);
        const bytes = decodeQr(context.getImageData(0, 0, canvas.width, canvas.height));
        if (bytes) {
          if (await this.sealer?.scanCode(id, bytes).catch(() => false)) return this.stopScan();
          this.scanNote = t(this.localize, "verifyScanOther");
        }
      }
      if (this.stream === stream) this.scanTimer = window.setTimeout(() => void tick(), 150);
    };
    void tick();
  }

  private stopScan(): void {
    window.clearTimeout(this.scanTimer);
    this.scanTimer = 0;
    this.stream?.getTracks().forEach((track) => track.stop());
    this.stream = null;
    this.scanning = "";
  }

  /** Scanning the other device's code: the camera, or the button that opens it. */
  private scanPart(v: VerificationView) {
    if (!v.canScan) return nothing;
    const note = this.scanNote ? html`<p role="status" class="note">${this.scanNote}</p>` : nothing;
    if (this.scanning === v.id)
      return html`<p>${t(this.localize, "verifyScanLead")}</p>
        <video class="scan" data-testid="verify-camera" aria-label=${t(this.localize, "verifyCameraLabel")} muted playsinline></video>
        ${note}
        <div class="row"><button type="button" class="button" @click=${() => this.stopScan()}>${t(this.localize, "verifyScanStop")}</button></div>`;
    return html`${note}<div class="row"><button type="button" class="button" @click=${() => void this.startScan(v.id)}>${t(this.localize, "verifyScanTheirs")}</button></div>`;
  }

  private verifyDialogs() {
    const v = this.verification;
    const name = (user: string) => (user === this.me ? t(this.localize, "yourOtherDevice") : (this.people[user]?.name ?? user));
    const unverifiedUsers = [...new Set(this.unverified.map((d) => d.user))];
    return html`${this.unverifiedOpen
      ? html`<dialog class="modal" aria-label=${t(this.localize, "unverifiedTitle")} @close=${() => (this.unverifiedOpen = false)}>
          <form method="dialog">
            <h2>${t(this.localize, "unverifiedTitle")}</h2>
            <p>${t(this.localize, "unverifiedLead")}</p>
            <ul>
              ${unverifiedUsers.map(
                (user) => html`<li class="row"><span>${user === this.me ? t(this.localize, "yourDevices") : (this.people[user]?.name ?? user)} · ${this.unverified.filter((d) => d.user === user).map((d) => d.device).join(", ")}</span>
                  <button type="button" class="button" @click=${() => ((this.unverifiedOpen = false), void this.sealer?.verify(user))}>${t(this.localize, "verify")}</button></li>`,
              )}
            </ul>
            <button class="button">${t(this.localize, "close")}</button>
          </form>
        </dialog>`
      : nothing}${v
      ? html`<dialog class="modal glass verify" aria-labelledby="verify-title" @close=${() => {
          this.stopScan();
          this.scanNote = "";
          if (this.verification && this.verification.state !== "done" && this.verification.state !== "unsigned" && this.verification.state !== "cancelled") void this.sealer?.cancelVerification(this.verification.id);
          this.verification = null;
        }}>
          <form method="dialog">
            ${v.state === "emoji"
              ? html`<div class="verify-head"><span class="shield">${lockIcon}</span><h2 id="verify-title">${v.user === this.me ? t(this.localize, "verifyOwnTitle") : t(this.localize, "verifyWhoTitle", { name: name(v.user) })}</h2></div>`
              : html`<h2 id="verify-title">${t(this.localize, "verifyTitle")}</h2>`}
            ${v.state === "requested"
              ? html`<p role="status">${t(this.localize, "verifyRequested", { name: name(v.user) })}</p>`
              : v.state === "incoming"
                ? html`<p>${t(this.localize, "verifyIncoming", { name: name(v.user) })}</p>
                    <div class="row"><button class="button">${t(this.localize, "verifyDecline")}</button>
                    <button type="button" class="button primary" @click=${() => void this.sealer?.acceptVerification(v.id)}>${t(this.localize, "verifyAccept")}</button></div>`
                : v.state === "qr" && v.qr
                  ? html`${this.scanning === v.id
                        ? nothing
                        : html`<p>${t(this.localize, "verifyScanThis")}</p>
                            ${qrSvg(v.qr, t(this.localize, "verifyCodeLabel"))}`}
                      ${this.scanPart(v)}
                      <div class="row"><button type="button" class="button" @click=${() => void this.sealer?.startEmoji(v.id)}>${t(this.localize, "verifyUseEmoji")}</button></div>`
                : v.state === "ready"
                  ? html`<p>${t(this.localize, "verifyChoose")}</p>
                      ${this.scanPart(v)}
                      <div class="row"><button type="button" class="button" @click=${() => void this.sealer?.startEmoji(v.id)}>${t(this.localize, "verifyUseEmoji")}</button></div>`
                : v.state === "scanned"
                  ? html`<p>${t(this.localize, "verifyScanned")}</p>
                      <div class="row"><button type="button" class="button" @click=${() => void this.sealer?.confirmScanned(v.id, false)}>${t(this.localize, "verifyScannedNo")}</button>
                      <button type="button" class="button primary" @click=${() => void this.sealer?.confirmScanned(v.id, true)}>${t(this.localize, "verifyScannedYes")}</button></div>`
                : v.state === "waiting"
                  ? html`<p role="status">${t(this.localize, v.scannedTheirs ? "verifyScannedWait" : "verifyWaiting")}</p>`
                  : v.state === "emoji"
                    ? this.emojiStep(v, name(v.user))
                    : v.state === "done"
                      ? html`<p role="status">${t(this.localize, "verifyDone")}</p>`
                      : v.state === "unsigned"
                        ? html`<p role="status">${t(this.localize, "verifyUnsigned")}</p>`
                      : html`<p role="status">${t(this.localize, "verifyCancelled", { reason: v.reason ?? "" })}</p>`}
            ${v.state === "done" || v.state === "unsigned" || v.state === "cancelled" || v.state === "requested" || v.state === "waiting" || v.state === "qr" || v.state === "ready" ? html`<button class="button">${t(this.localize, "close")}</button>` : nothing}
          </form>
        </dialog>`
      : nothing}`;
  }

  /** The seven emoji to compare, numbered and named, with both devices and the warning (board ChatVerify). */
  private emojiStep(v: VerificationView, who: string) {
    const own = v.user === this.me;
    const device = v.device ?? "";
    const added = this.otherAdded && this.otherAdded.id === `${v.user}|${device}` && this.otherAdded.at ? new Intl.DateTimeFormat(lang(), { dateStyle: "medium" }).format(new Date(this.otherAdded.at)) : "";
    const theirs = own ? t(this.localize, "verifyYourDevice", { device }) : t(this.localize, "verifyTheirDevice", { name: who, device });
    const here = browserName();
    return html`<p class="lead">${t(this.localize, own ? "verifyLeadOwn" : "verifyLead", { name: who, device })}</p>
      <p class="devices">
        <span class="device">${here ? t(this.localize, "verifyThisBrowserIs", { browser: here }) : t(this.localize, "verifyThisBrowser")}</span>
        <span aria-hidden="true">·</span>
        <span class="device">${added ? t(this.localize, "verifyDeviceAdded", { device: theirs, date: added }) : theirs}</span>
      </p>
      <ol class="sas" data-testid="verify-emoji" aria-label=${t(this.localize, "verifyEmojiLabel")}>
        ${(v.emoji ?? []).map(
          (n, i) => html`<li><span class="n">${i + 1}</span><span class="glyph" aria-hidden="true">${EMOJI[n]}</span><span class="word" lang="en">${EMOJI_NAMES[n]}</span></li>`,
        )}
      </ol>
      <p class="never">${t(this.localize, "verifyNever")}</p>
      <div class="row end">
        <button type="button" class="button mismatch" @click=${() => void this.sealer?.confirmEmoji(v.id, false)}>${t(this.localize, "verifyDifferent")}</button>
        <button type="button" class="button match" @click=${() => void this.sealer?.confirmEmoji(v.id, true)}>${t(this.localize, "verifySame")}</button>
      </div>`;
  }

  /** When the other device was added, if the server says (asked once per verification). */
  private async loadOtherDevice(v: VerificationView): Promise<void> {
    const key = `${v.user}|${v.device ?? ""}`;
    if (!v.device || this.otherAdded?.id === key) return;
    this.otherAdded = { id: key, at: 0 };
    const keys = await call<{ devices?: { device: string; addedAt?: number | null }[] }>("GET", `/chat/keys?user=${encodeURIComponent(v.user)}`).catch(() => null);
    const at = keys?.devices?.find((d) => d.device === v.device)?.addedAt ?? 0;
    if (this.otherAdded?.id === key) this.otherAdded = { id: key, at };
  }

  private recoveryDialog() {
    if (!this.recoveryOpen) return nothing;
    const r = this.recovery;
    const close = () => ((this.recoveryOpen = false), (this.recoveryKey = ""), (this.recoveryNote = ""), (this.escrow = null));
    return html`<dialog class="modal recovery" aria-label=${t(this.localize, "recoveryTitle")} @close=${close}>
      <form method="dialog" @submit=${(e: Event) => (r?.set && !r.here ? this.recoverWithKey(e) : undefined)}>
        <h2>${t(this.localize, "recoveryTitle")}</h2>
        ${this.recoveryKey
          ? html`<p>${t(this.localize, "recoveryKeyShown")}</p>
              <p><code class="recovery-key" data-testid="recovery-key">${this.recoveryKey}</code></p>
              ${r?.escrow ? html`<p class="muted">${t(this.localize, "recoveryEscrow")}</p>` : nothing}
              <div class="row"><button type="button" class="button primary" @click=${close}>${t(this.localize, "recoverySaved")}</button></div>`
          : !r?.set
            ? html`<p>${t(this.localize, "recoverySetUpLead")}</p>
                ${this.escrowLines()}
                <div class="row"><button type="button" class="button" @click=${close}>${t(this.localize, "cancel")}</button>
                <button type="button" class="button primary" ?disabled=${this.recoveryBusy || this.escrowLoading} @click=${() => void this.setUpRecovery()}>${t(this.localize, "recoverySetUp")}</button></div>`
            : !r.here
              ? html`<p>${t(this.localize, "recoveryEnterLead")}</p>
                  <label>${t(this.localize, "recoveryKeyLabel")}<input class="input" name="recoveryKey" autocomplete="off" spellcheck="false" required /></label>
                  <div class="row"><button type="button" class="button" @click=${close}>${t(this.localize, "cancel")}</button>
                  <button class="button primary" ?disabled=${this.recoveryBusy}>${t(this.localize, "recoveryEnter")}</button></div>`
              : html`<p>${t(this.localize, "recoveryHere")}</p>
                  <div class="row"><button type="button" class="button" @click=${() => (close(), void this.sealer?.verify(this.me))}>${t(this.localize, "verifyMine")}</button>
                  <button type="button" class="button primary" @click=${close}>${t(this.localize, "close")}</button></div>`}
        ${this.recoveryNote ? html`<p role="status" class="note">${this.recoveryNote}</p>` : nothing}
      </form>
    </dialog>`;
  }

  /** Sealed messages opened on this device (or marked as not readable). */
  private async reveal(list: Message[]): Promise<Message[]> {
    const sealer = this.sealer;
    this.confirmedSeen = sealer?.confirmed ?? 0;
    return Promise.all(
      list.map(async (m) => {
        if (!m.sealed || m.deleted || !sealer) return m;
        const roomId = this.rooms.find((r) => r.id === m.room)?.roomId ?? "";
        const opened = await sealer.open(m.room, roomId, m.sealed, m.sender, m.id, m.thread);
        return opened === null ? { ...m, text: "", locked: true, fromBackup: false } : { ...m, text: opened.text, locked: false, fromBackup: opened.fromBackup };
      }),
    );
  }

  private async openThread(id: string): Promise<void> {
    this.thread = id;
    this.taskMade = "";
    const r = await call<{ messages: Message[]; people: Record<string, Person> }>("GET", `/chat/rooms/${encodeURIComponent(this.current!)}/messages?thread=${encodeURIComponent(id)}`);
    this.people = { ...this.people, ...r.people };
    this.threadMessages = await this.reveal(r.messages);
  }

  private name(id: string): string {
    return this.people[id]?.name ?? id;
  }

  private roomName(r: RoomItem): string {
    if (r.kind === "direct") return (r.with ?? []).map((w) => this.name(w)).join(", ") || t(this.localize, "directMessage");
    return r.name;
  }

  /** Mentioned colleagues: "@Name" written for members of the room. */
  private mentions(text: string): string[] {
    const out: string[] = [];
    for (const m of this.members) {
      const p = this.people[m.id];
      if (p?.email && text.includes(`@${p.name.split(" ")[0]}`)) out.push(p.email);
    }
    return out;
  }

  private async send(e: Event, thread?: string): Promise<void> {
    e.preventDefault();
    const form = e.target as HTMLFormElement;
    const box = form.querySelector("textarea")!;
    const decision = (form.querySelector("input.decision") as HTMLInputElement | null)?.checked ?? false;
    const text = box.value.trim();
    // The room as it was when sending began (switching rooms meanwhile
    // must not send it elsewhere).
    const current = this.current;
    const room = this.room();
    if (!text || !current || !room) return;
    try {
      if (room.encrypted) {
        if (!this.sealer || !room.roomId) throw new Error(t(this.localize, "noRoomKey"));
        await this.sealer.send(current, room.roomId, text, thread);
      } else {
        // A room this browser saw sealed is never written to in the clear.
        if (await this.sealer?.pinned(current).catch(() => false)) throw new Error(t(this.localize, "notSealed"));
        await call("POST", `/chat/rooms/${encodeURIComponent(current)}/messages`, { text, thread, mentions: this.mentions(text), decision });
      }
      box.value = "";
      if (thread) await this.openThread(thread);
      else if (this.current === current) {
        await this.loadMessages(current);
        await this.updateComplete;
        this.scrollDown();
      }
    } catch (err) {
      this.error = err instanceof ApiError ? err.message : String(err);
    }
  }

  private keydown(e: KeyboardEvent): void {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      (e.target as HTMLTextAreaElement).form?.requestSubmit();
      return;
    }
    if (this.current && Date.now() - this.lastTyping > 3000) {
      this.lastTyping = Date.now();
      void call("POST", `/chat/rooms/${encodeURIComponent(this.current)}/typing`).catch(() => undefined);
    }
  }

  private async react(m: Message, key: string): Promise<void> {
    const one = await call<Message>("POST", `/chat/messages/${encodeURIComponent(m.id)}/reactions`, { key });
    this.messages = this.messages.map((x) => (x.id === m.id ? { ...x, reactions: one.reactions } : x));
    this.threadMessages = this.threadMessages.map((x) => (x.id === m.id ? { ...x, reactions: one.reactions } : x));
  }

  /** Editing or deleting a message asks in a dialog of its own. */
  @state() private asking: { kind: "edit" | "delete"; m: Message; text: string } | { kind: "leave"; room: RoomItem; text: string } | null = null;

  private async edit(m: Message): Promise<void> {
    this.asking = { kind: "edit", m, text: m.text };
    await this.updateComplete;
    this.renderRoot.querySelector<HTMLDialogElement>("dialog.ask")?.showModal();
  }

  private async deleteMessage(m: Message): Promise<void> {
    this.asking = { kind: "delete", m, text: "" };
    await this.updateComplete;
    this.renderRoot.querySelector<HTMLDialogElement>("dialog.ask")?.showModal();
  }

  private closeAsk(): void {
    this.renderRoot.querySelector<HTMLDialogElement>("dialog.ask")?.close();
    this.asking = null;
  }

  private async answerAsk(e: SubmitEvent): Promise<void> {
    e.preventDefault();
    const asked = this.asking;
    if (!asked) return;
    this.closeAsk();
    if (asked.kind === "leave") {
      await this.leave(asked.room.id);
      return;
    }
    if (asked.kind === "delete") {
      await call("DELETE", `/chat/messages/${encodeURIComponent(asked.m.id)}`);
      await this.refresh(asked.m.id);
      return;
    }
    if (!asked.text.trim() || asked.text === asked.m.text) return;
    await this.saveEdit(asked.m, asked.text);
  }

  private askDialog() {
    const a = this.asking;
    if (!a) return nothing;
    return html`<dialog class="ask" aria-labelledby="ask-title" @cancel=${() => (this.asking = null)}>
      <form method="dialog" @submit=${this.answerAsk}>
        <h2 id="ask-title">${a.kind === "leave" ? t(this.localize, "leaveSure", { room: this.roomName(a.room) }) : t(this.localize, a.kind === "edit" ? "editMessage" : "deleteSure")}</h2>
        ${a.kind === "edit"
          ? html`<textarea aria-label=${t(this.localize, "editMessage")} .value=${a.text} @input=${(e: InputEvent) => (this.asking = { ...a, text: (e.target as HTMLTextAreaElement).value })}></textarea>`
          : nothing}
        <div class="ask-actions">
          <button type="button" @click=${() => this.closeAsk()}>${t(this.localize, "cancel")}</button>
          <button type="submit" class=${a.kind === "edit" ? "primary" : "danger"}>${t(this.localize, a.kind === "edit" ? "save" : a.kind === "leave" ? "leave" : "delete")}</button>
        </div>
      </form>
    </dialog>`;
  }

  private async saveEdit(m: Message, text: string): Promise<void> {
    if (await this.sealer?.pinned(m.room).catch(() => false)) {
      this.error = t(this.localize, "notSealed");
      return;
    }
    await call("PATCH", `/chat/messages/${encodeURIComponent(m.id)}`, { text });
    await this.refresh(m.id);
  }

  private async createRoom(e: Event): Promise<void> {
    e.preventDefault();
    const form = e.target as HTMLFormElement;
    const get = (n: string) => (form.elements.namedItem(n) as HTMLInputElement | null)?.value ?? "";
    const direct = this.creating === "direct";
    // What is still typed counts as picked.
    const typed = form.querySelector<HTMLInputElement>("input.people")?.value.trim() ?? "";
    if (typed) this.pick({ name: typed, email: typed });
    if (direct && this.picks.length !== 1) {
      this.error = t(this.localize, "directOnePerson");
      return;
    }
    try {
      const r = await call<{ id: string }>("POST", "/chat/rooms", {
        kind: direct ? "direct" : this.newPrivate ? "private" : "channel",
        name: direct ? "" : get("name"),
        topic: direct ? "" : get("topic"),
        members: this.picks.map((p) => p.email),
        encrypted: (form.elements.namedItem("encrypted") as HTMLInputElement | null)?.checked ?? false,
      });
      this.closeNew();
      await this.loadRooms();
      await this.open(r.id);
    } catch (err) {
      this.error = err instanceof ApiError ? err.message : String(err);
    }
  }

  /** Opens the new-conversation dialog on a tab, asking again whether end-to-end rooms are allowed. */
  private startNew(kind: "room" | "direct"): void {
    this.error = "";
    this.picks = [];
    this.suggestions = [];
    this.newPrivate = true;
    this.creating = kind;
    void call<{ encryptedRooms?: boolean }>("GET", "/chat/policy")
      .then((r) => (this.encryptedAllowed = !!r.encryptedRooms))
      .catch(() => undefined);
  }

  private closeNew(): void {
    this.creating = null;
    this.error = "";
    this.picks = [];
    this.suggestions = [];
    this.suggested = -1;
    window.clearTimeout(this.suggestTimer);
  }

  private async switchKind(kind: "room" | "direct"): Promise<void> {
    if (this.creating === kind) return;
    this.creating = kind;
    this.error = "";
    // A direct message is with one person.
    if (kind === "direct") this.picks = this.picks.slice(0, 1);
    await this.updateComplete;
    this.renderRoot.querySelector<HTMLElement>(`#tab-${kind}`)?.focus();
  }

  /** The tabs, by arrow keys (Home and End too), as a tab list goes. */
  private tabKeys(e: KeyboardEvent): void {
    const rtl = getComputedStyle(this).direction === "rtl";
    const next = rtl ? "ArrowLeft" : "ArrowRight";
    const prev = rtl ? "ArrowRight" : "ArrowLeft";
    if (![next, prev, "Home", "End"].includes(e.key)) return;
    e.preventDefault();
    const kind = e.key === "Home" ? "room" : e.key === "End" ? "direct" : this.creating === "room" ? "direct" : "room";
    void this.switchKind(kind);
  }

  private pick(p: Pick): void {
    const email = p.email.trim();
    if (!email || this.picks.some((x) => x.email.toLowerCase() === email.toLowerCase())) return;
    this.picks = this.creating === "direct" ? [{ ...p, email }] : [...this.picks, { ...p, email }];
    this.suggestions = [];
    this.suggested = -1;
    const input = this.renderRoot.querySelector<HTMLInputElement>("input.people");
    if (input) input.value = "";
  }

  private unpick(p: Pick): void {
    this.picks = this.picks.filter((x) => x !== p);
    void this.updateComplete.then(() => this.renderRoot.querySelector<HTMLInputElement>("input.people")?.focus());
  }

  /** Colleagues whose name or address has what is typed (asked a moment after typing stops). */
  private peopleInput(e: InputEvent): void {
    const input = e.target as HTMLInputElement;
    // A comma or semicolon ends an address.
    if (/[,;]/.test(input.value)) {
      for (const part of input.value.split(/[,;]/).map((x) => x.trim()).filter(Boolean)) this.pick({ name: part, email: part });
      return;
    }
    const q = input.value.trim();
    window.clearTimeout(this.suggestTimer);
    if (!q) {
      this.suggestions = [];
      this.suggested = -1;
      return;
    }
    this.suggestTimer = window.setTimeout(async () => {
      const r = await call<{ people: Pick[] }>("GET", `/chat/people?q=${encodeURIComponent(q)}`).catch(() => ({ people: [] as Pick[] }));
      if (input.value.trim() !== q) return;
      this.suggestions = r.people.filter((p) => !this.picks.some((x) => x.email.toLowerCase() === p.email.toLowerCase()));
      this.suggested = this.suggestions.length ? 0 : -1;
    }, 150);
  }

  private peopleKeys(e: KeyboardEvent): void {
    const input = e.target as HTMLInputElement;
    const n = this.suggestions.length;
    if (e.key === "ArrowDown" && n) {
      e.preventDefault();
      this.suggested = (this.suggested + 1) % n;
    } else if (e.key === "ArrowUp" && n) {
      e.preventDefault();
      this.suggested = (this.suggested - 1 + n) % n;
    } else if (e.key === "Escape" && n) {
      // Closes the suggestions, not the dialog.
      e.preventDefault();
      e.stopPropagation();
      this.suggestions = [];
      this.suggested = -1;
    } else if (e.key === "Enter" && (input.value.trim() || n)) {
      e.preventDefault();
      const chosen = this.suggestions[this.suggested];
      if (chosen) this.pick(chosen);
      else this.pick({ name: input.value.trim(), email: input.value.trim() });
    } else if (e.key === "Backspace" && !input.value && this.picks.length) {
      this.picks = this.picks.slice(0, -1);
    }
  }

  private newDialog() {
    const kind = this.creating;
    if (!kind) return nothing;
    const direct = kind === "direct";
    const full = direct && this.picks.length >= 1;
    const active = this.suggestions[this.suggested];
    return html`<dialog class="modal glass new" aria-labelledby="new-title" @close=${() => this.closeNew()}>
      <div class="dialog-head">
        <h2 id="new-title">${t(this.localize, "newConversation")}</h2>
        <button type="button" class="icon plain" aria-label=${t(this.localize, "close")} @click=${() => this.closeNew()}>×</button>
      </div>
      <div class="tabs" role="tablist" aria-label=${t(this.localize, "conversationKind")} @keydown=${this.tabKeys}>
        <button type="button" role="tab" id="tab-room" aria-controls="new-form" aria-selected=${direct ? "false" : "true"} tabindex=${direct ? -1 : 0} @click=${() => this.switchKind("room")}>${t(this.localize, "newRoom")}</button>
        <button type="button" role="tab" id="tab-direct" aria-controls="new-form" aria-selected=${direct ? "true" : "false"} tabindex=${direct ? 0 : -1} @click=${() => this.switchKind("direct")}>${t(this.localize, "directMessage")}</button>
      </div>
      <form id="new-form" role="tabpanel" aria-labelledby=${direct ? "tab-direct" : "tab-room"} @submit=${this.createRoom}>
        ${direct
          ? nothing
          : html`<label class="field">${t(this.localize, "roomName")}<input class="input" name="name" required autofocus autocomplete="off" /></label>
              <label class="field"><span>${t(this.localize, "roomTopic")} <span class="quiet">${t(this.localize, "optional")}</span></span><input class="input" name="topic" autocomplete="off" /></label>
              <fieldset class="join">
                <legend>${t(this.localize, "whoCanJoin")}</legend>
                <label class="choice"><input type="radio" name="visibility" value="private" .checked=${this.newPrivate} @change=${() => (this.newPrivate = true)} /><span><span class="choice-title">${t(this.localize, "joinPrivate")}</span><span class="choice-note">${t(this.localize, "joinPrivateNote")}</span></span></label>
                <label class="choice"><input type="radio" name="visibility" value="channel" .checked=${!this.newPrivate} @change=${() => (this.newPrivate = false)} /><span><span class="choice-title">${this.orgName ? t(this.localize, "joinEveryone", { org: this.orgName }) : t(this.localize, "joinEveryoneHere")}</span><span class="choice-note">${t(this.localize, "joinEveryoneNote")}</span></span></label>
              </fieldset>`}
        ${this.encryptedAllowed
          ? html`<label class="check"><input type="checkbox" name="encrypted" /><span>${t(this.localize, "encryptedOption")} <span class="quiet">· ${t(this.localize, "encryptedOptionNote")}</span></span></label>`
          : nothing}
        <div class="field">
          <label for="people-input">${t(this.localize, direct ? "directWith" : "invitePeople")}</label>
          <div class="chips">
            ${this.picks.map(
              (p) => html`<span class="chip">${p.name === p.email ? p.email : p.name}<button type="button" aria-label=${t(this.localize, "removePerson", { name: p.name })} @click=${() => this.unpick(p)}>×</button></span>`,
            )}
            <input
              id="people-input"
              class="people"
              role="combobox"
              aria-autocomplete="list"
              aria-expanded=${this.suggestions.length ? "true" : "false"}
              aria-controls="people-list"
              aria-activedescendant=${active ? `person-${this.suggested}` : ""}
              autocomplete="off"
              ?autofocus=${direct}
              ?hidden=${full}
              placeholder=${t(this.localize, "nameOrEmail")}
              @input=${this.peopleInput}
              @keydown=${this.peopleKeys}
              @blur=${(e: FocusEvent) => {
                const v = (e.target as HTMLInputElement).value.trim();
                if (v && !this.suggestions.length) this.pick({ name: v, email: v });
              }}
            />
          </div>
          <ul class="suggestions" id="people-list" role="listbox" aria-label=${t(this.localize, "suggestions")} ?hidden=${!this.suggestions.length}>
            ${this.suggestions.map(
              (p, i) => html`<li id=${`person-${i}`} role="option" aria-selected=${i === this.suggested ? "true" : "false"} @mousedown=${(e: Event) => e.preventDefault()} @click=${() => this.pick(p)}>
                <span>${p.name}</span> <span class="quiet">${p.email}</span>
              </li>`,
            )}
          </ul>
        </div>
        ${this.error ? html`<p class="error" role="alert">${this.error}</p>` : nothing}
        <div class="row end">
          <button type="button" class="button" @click=${() => this.closeNew()}>${t(this.localize, "cancel")}</button>
          <button class="button primary">${t(this.localize, direct ? "startConversation" : "createRoom")}</button>
        </div>
      </form>
    </dialog>`;
  }

  private async browse(): Promise<void> {
    this.directory = (await call<{ rooms: RoomItem[] }>("GET", "/chat/directory")).rooms;
  }

  private isOwner(): boolean {
    return this.members.some((m) => m.id === this.me && m.role === "owner");
  }

  private async share(id: string): Promise<void> {
    this.error = "";
    try {
      await call("POST", `/chat/rooms/${encodeURIComponent(id)}/share`);
      await this.loadRooms();
    } catch (e) {
      this.error = (e as Error).message;
    }
  }

  private async invite(e: Event, id: string): Promise<void> {
    e.preventDefault();
    const field = (e.target as HTMLFormElement).elements.namedItem("people") as HTMLInputElement;
    const people = field.value.split(",").map((a) => a.trim()).filter(Boolean);
    if (!people.length) return;
    this.error = "";
    try {
      await call("PATCH", `/chat/rooms/${encodeURIComponent(id)}`, { invite: people });
      field.value = "";
      await this.open(id);
    } catch (err) {
      this.error = (err as Error).message;
    }
  }

  private async saveTopic(e: Event, id: string): Promise<void> {
    e.preventDefault();
    const topic = ((e.target as HTMLFormElement).elements.namedItem("topic") as HTMLInputElement).value;
    this.error = "";
    try {
      await call("PATCH", `/chat/rooms/${encodeURIComponent(id)}`, { topic });
      await this.loadRooms();
    } catch (err) {
      this.error = (err as Error).message;
    }
  }

  /** Leaving asks first, in the page's own dialog. */
  private async askLeave(): Promise<void> {
    const room = this.room();
    if (!room) return;
    this.detailsOpen = false;
    this.asking = { kind: "leave", room, text: "" };
    await this.updateComplete;
    this.renderRoot.querySelector<HTMLDialogElement>("dialog.ask")?.showModal();
  }

  private async leave(id: string): Promise<void> {
    try {
      await call("POST", `/chat/rooms/${encodeURIComponent(id)}/leave`);
    } catch (err) {
      this.error = (err as Error).message;
      return;
    }
    this.current = null;
    this.thread = null;
    this.detail = false;
    this.members = [];
    this.messages = [];
    const url = new URL(location.href);
    url.searchParams.delete("room");
    url.searchParams.delete("thread");
    history.replaceState(null, "", url);
    await this.loadRooms().catch(() => undefined);
    const next = this.rooms.find((r) => r.state === "join")?.id;
    if (next) await this.open(next, undefined, false);
  }

  /** Room details: topic, members (and inviting), partners, notifications, leaving. */
  private detailsPanel() {
    const room = this.room();
    if (!this.detailsOpen || !room) return nothing;
    const close = () => ((this.detailsOpen = false), (this.error = ""));
    const shown = this.members.filter((m) => m.state === "join" || m.state === "invite");
    const joined = room.state === "join";
    return html`<dialog class="modal glass details" aria-labelledby="details-title" @close=${close}>
      <div class="dialog-head">
        <h2 id="details-title">${t(this.localize, "roomDetails")}</h2>
        <button type="button" class="icon plain" aria-label=${t(this.localize, "close")} @click=${close}>×</button>
      </div>
      <div class="details-body">
        ${room.kind === "direct"
          ? nothing
          : html`<section aria-labelledby="details-topic">
              <h3 id="details-topic">${t(this.localize, "roomTopic")}</h3>
              ${joined
                ? html`<form class="topic" @submit=${(e: Event) => this.saveTopic(e, room.id)}>
                    <input class="input" name="topic" aria-labelledby="details-topic" .value=${room.topic} maxlength="500" autocomplete="off" />
                    <button class="button">${t(this.localize, "save")}</button>
                  </form>`
                : html`<p>${room.topic || t(this.localize, "noTopic")}</p>`}
            </section>`}
        <section aria-labelledby="details-members">
          <h3 id="details-members">${t(this.localize, "members", { count: shown.filter((m) => m.state === "join").length })}</h3>
          <ul class="people-list">
            ${shown.map(
              (m) => html`<li>${this.avatar(m.id)}<span class="who-name">${m.id === this.me ? t(this.localize, "you") : this.name(m.id)}</span>${m.role === "owner"
                  ? html`<span class="quiet">${t(this.localize, "owner")}</span>`
                  : m.state === "invite"
                    ? html`<span class="quiet">${t(this.localize, "invited")}</span>`
                    : nothing}</li>`,
            )}
          </ul>
          ${room.kind !== "direct" && joined
            ? html`<form class="invite" @submit=${(e: Event) => this.invite(e, room.id)}>
                <label>${t(this.localize, "invite")}<input class="input" name="people" required autocomplete="off" placeholder=${room.federated ? t(this.localize, "addressesOrPartners") : t(this.localize, "addresses")} /></label>
                <button class="button primary">${t(this.localize, "inviteButton")}</button>
              </form>`
            : nothing}
        </section>
        ${room.federated
          ? html`<p class="shared">${t(this.localize, "sharedWithPartners")} <code>${room.roomId ?? ""}</code></p>`
          : this.federation && room.kind !== "direct" && !room.encrypted && this.isOwner()
            ? html`<p><button class="button" @click=${() => this.share(room.id)}>${t(this.localize, "shareWithPartners")}</button></p>`
            : nothing}
        <section aria-labelledby="details-notifications">
          <h3 id="details-notifications">${t(this.localize, "notifications")}</h3>
          <p class="quiet">${t(this.localize, room.kind === "direct" ? "notificationsDirect" : "notificationsRoom")}</p>
        </section>
        ${this.error ? html`<p class="error" role="alert">${this.error}</p>` : nothing}
        ${joined ? html`<button class="button danger-line" @click=${() => void this.askLeave()}>${t(this.localize, room.kind === "direct" ? "leaveConversation" : "leaveRoom")}</button>` : nothing}
      </div>
    </dialog>`;
  }

  private async join(id: string): Promise<void> {
    await call("POST", `/chat/rooms/${encodeURIComponent(id)}/join`);
    this.directory = null;
    await this.loadRooms();
    await this.open(id);
  }

  private async startTask(m: Message): Promise<void> {
    this.taskFor = m;
    this.projects = (await call<{ projects: { id: string; name: string }[] }>("GET", "/tasks/projects").catch(() => ({ projects: [] }))).projects;
  }

  private async makeTask(e: Event): Promise<void> {
    e.preventDefault();
    const m = this.taskFor;
    if (!m) return;
    const form = e.target as HTMLFormElement;
    const get = (n: string) => (form.elements.namedItem(n) as HTMLInputElement | HTMLSelectElement | null)?.value ?? "";
    try {
      const due = get("due");
      const made = await call<{ id: string }>("POST", "/tasks/tasks", {
        project: get("project"),
        title: get("title"),
        notes: m.text,
        assignee: get("assignee") || undefined,
        dueAt: due ? new Date(due).getTime() : undefined,
        source: `/chat?room=${encodeURIComponent(m.room)}&thread=${encodeURIComponent(m.thread ?? m.id)}`,
      });
      this.taskMade = made.id;
      this.taskFor = null;
    } catch (err) {
      this.error = err instanceof ApiError ? err.message : String(err);
    }
  }

  private async pickFile(): Promise<void> {
    const r = await call<{ items: { id: string; name: string; mime: string; kind: string }[] }>("GET", "/drive/items").catch(() => ({ items: [] }));
    this.files = r.items.filter((i) => i.kind !== "folder");
  }

  private async sendFile(id: string): Promise<void> {
    if (!this.current) return;
    this.files = null;
    // A link is plain text: never into a room this browser saw sealed.
    if (this.room()?.encrypted || (await this.sealer?.pinned(this.current).catch(() => false))) {
      this.error = t(this.localize, "notSealed");
      return;
    }
    await call("POST", `/chat/rooms/${encodeURIComponent(this.current)}/messages`, { text: "", file: id });
    await this.loadMessages(this.current);
  }

  /** The person's "Chat files" folder in Drive (made when missing). */
  private async chatFolder(): Promise<string> {
    const names = [t(this.localize, "chatFilesFolder"), "Chat files"];
    const root = await call<{ items: { id: string; name: string; kind: string }[] }>("GET", "/drive/items");
    const found = names.map((n) => root.items.find((i) => i.kind === "folder" && i.name === n)).find(Boolean);
    if (found) return found.id;
    return (await call<{ id: string }>("POST", "/drive/folders", { name: names[0] })).id;
  }

  /**
   * Attach: a file from this device goes up into the person's Drive, in
   * "Chat files", in parts, then into the room as a Drive file message
   * (never into an end-to-end room: a link is plain text).
   */
  private async attach(e: Event): Promise<void> {
    const input = e.target as HTMLInputElement;
    const file = input.files?.[0];
    input.value = "";
    const current = this.current;
    if (!file || !current) return;
    this.error = "";
    if (this.room()?.encrypted || (await this.sealer?.pinned(current).catch(() => false))) {
      this.error = t(this.localize, "notSealed");
      return;
    }
    this.uploading = file.name;
    try {
      const parent = await this.chatFolder();
      const mime = file.type || "application/octet-stream";
      const up = await call<{ id: string; partSize?: number }>("POST", "/drive/uploads", { name: file.name, size: file.size, mime, parent });
      const part = up.partSize && up.partSize > 0 ? up.partSize : 16 * 1024 * 1024;
      const path = `/api/v1/drive/uploads/${encodeURIComponent(up.id)}`;
      for (let i = 0, at = 0; at < file.size || i === 0; i++, at += part) {
        const r = await fetch(`${path}/parts/${i}`, { method: "PUT", headers: { "X-Requested-With": "ortus", "Content-Type": "application/octet-stream" }, body: file.slice(at, at + part) });
        if (!r.ok) {
          const body = (await r.json().catch(() => null)) as { error?: { message?: string } } | null;
          throw new Error(body?.error?.message ?? r.statusText);
        }
      }
      const item = await call<{ id: string }>("POST", `/drive/uploads/${encodeURIComponent(up.id)}/finish`);
      if (this.current !== current) return;
      await call("POST", `/chat/rooms/${encodeURIComponent(current)}/messages`, { text: "", file: item.id });
      await this.loadMessages(current);
      await this.updateComplete;
      this.scrollDown();
    } catch (err) {
      this.error = t(this.localize, "uploadFailed", { name: file.name, reason: err instanceof Error ? err.message : String(err) });
    } finally {
      this.uploading = "";
    }
  }

  private avatar(id: string, big = false): TemplateResult {
    const n = this.name(id);
    const person = this.people[id];
    return html`<ortus-avatar class="avatar ${big ? "big" : ""}" aria-hidden="true" .style=${`background: ${tone(n)}`} .name=${n} .user=${person?.local ? id : ""} .email=${person?.local ? (person.email ?? "") : ""}></ortus-avatar>`;
  }

  private body(m: Message): TemplateResult {
    if (m.deleted) return html`<p class="gone">${t(this.localize, "deleted")}</p>`;
    if (m.locked) return html`<p class="gone">🔒 ${t(this.localize, "cannotRead")}</p>`;
    if (m.hook?.alert) return html`<p><span class="alert-chip">${t(this.localize, "alert")}</span> ${m.text}</p>`;
    // @Name of a mentioned person stands out.
    const names = (m.mentions ?? []).map((id) => `@${this.name(id).split(" ")[0]}`);
    const parts = names.length ? m.text.split(new RegExp(`(${names.map((n) => n.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|")})`)) : [m.text];
    return html`<p>${parts.map((p) => (names.includes(p) ? html`<span class="mention">${p}</span>` : p))}${m.editedAt ? html` <small class="muted">${t(this.localize, "edited")}</small>` : nothing}</p>${m.fromBackup ? html`<p class="gone from-backup">${t(this.localize, "fromBackup")}</p>` : nothing}`;
  }

  private message(m: Message, inThread = false): TemplateResult {
    const mine = m.sender === this.me;
    // Focusable, so its actions (shown on hover) are reached from the keyboard too.
    return html`<article class=${inThread ? "post" : "msg"} tabindex="0" aria-label=${t(this.localize, "messageFrom", { who: this.name(m.sender) })}>
      ${inThread ? nothing : this.avatar(m.sender, true)}
      <div>
        <div class="who"><strong>${mine && inThread ? t(this.localize, "you") : this.name(m.sender)}</strong><span class="muted">${hm(m.at)}</span></div>
        ${m.decision && inThread
          ? html`<div class="decision" role="note"><small>${t(this.localize, "decisionRecorded")}</small>${this.body(m)}</div>`
          : this.body(m)}
        ${m.file ? this.fileOf(m.file) : nothing}
        ${m.reactions.length || (!inThread && m.replies)
          ? html`<div class="reactions">${m.reactions.map((r) => html`<button class=${r.who.includes(this.me) ? "mine" : ""} aria-pressed=${r.who.includes(this.me) ? "true" : "false"} aria-label=${t(this.localize, "reactedWith", { key: r.key, count: r.who.length })} @click=${() => this.react(m, r.key)}>${r.key} · ${r.who.length}</button>`)}${!inThread && m.replies
              ? html`<button class="replies" @click=${() => this.openThread(m.id)}>${t(this.localize, "replies", { count: m.replies })}</button>`
              : nothing}</div>`
          : nothing}
        ${m.decision && inThread && this.tasksInstalled
          ? html`<button class="button wide" @click=${() => this.startTask(m)}>${t(this.localize, "turnIntoTask")}</button>${this.taskMade ? html`<a href=${`/tasks?task=${encodeURIComponent(this.taskMade)}`}>${t(this.localize, "taskMade")}</a>` : nothing}`
          : nothing}
      </div>
      ${m.deleted || inThread
        ? nothing
        : html`<div class="actions" role="toolbar" aria-label=${t(this.localize, "messageActions")}>
            ${REACTIONS.map((k) => html`<button aria-label=${t(this.localize, "reactWith", { key: k })} @click=${() => this.react(m, k)}>${k}</button>`)}
            <button @click=${() => this.openThread(m.id)}>${t(this.localize, "replyInThread")}</button>
            ${mine ? html`${m.sealed ? nothing : html`<button @click=${() => this.edit(m)}>${t(this.localize, "edit")}</button>`}<button @click=${() => this.deleteMessage(m)}>${t(this.localize, "delete")}</button>` : nothing}
          </div>`}
    </article>`;
  }

  /** A Drive file in a message: an image shows its thumbnail with its name and size; anything else (or an image without one) is a chip. */
  private fileOf(f: { id: string; name: string; mime: string }): TemplateResult {
    const href = `/drive?file=${encodeURIComponent(f.id)}`;
    const info = this.fileInfo[f.id];
    if (f.mime.startsWith("image/") && !info?.noThumb) {
      if (!this.described.has(f.id)) {
        this.described.add(f.id);
        queueMicrotask(() => void this.describeFile(f.id));
      }
      return html`<a class="image" href=${href}>
        <img src=${`/api/v1/drive/items/${encodeURIComponent(f.id)}/thumbnail`} alt="" loading="lazy" @error=${() => (this.fileInfo = { ...this.fileInfo, [f.id]: { ...this.fileInfo[f.id], noThumb: true } })} />
        <span class="caption">${f.name}${info?.size !== undefined ? ` · ${fileSize(info.size)}` : ""}</span>
      </a>`;
    }
    return html`<a class="file" href=${href}><i>${(f.name.split(".").pop() ?? "").slice(0, 4).toUpperCase()}</i><span>${f.name}</span></a>`;
  }

  /** An image's size, from Drive (someone it is not shared with sees just its name). */
  private async describeFile(id: string): Promise<void> {
    const item = await call<{ size?: number }>("GET", `/drive/items/${encodeURIComponent(id)}`).catch(() => null);
    if (typeof item?.size === "number") this.fileInfo = { ...this.fileInfo, [id]: { ...this.fileInfo[id], size: item.size } };
  }

  private dialogs(): TemplateResult {
    return html`${this.recoveryDialog()}${this.verifyDialogs()}${this.newDialog()}${this.detailsPanel()}
      ${this.directory
        ? html`<dialog class="modal" aria-label=${t(this.localize, "browseChannels")} @close=${() => (this.directory = null)}>
            <form @submit=${(e: Event) => e.preventDefault()}>
              <h2>${t(this.localize, "browseChannels")}</h2>
              <ul>
                ${this.directory.map((r) => html`<li class="row"><span># ${r.name} <small class="muted">${r.topic}</small></span> <button type="button" class="button" @click=${() => this.join(r.id)}>${t(this.localize, "join")}</button></li>`)}
              </ul>
              <button type="button" class="button" @click=${() => (this.directory = null)}>${t(this.localize, "close")}</button>
            </form>
          </dialog>`
        : nothing}
      ${this.taskFor
        ? html`<dialog class="modal" aria-label=${t(this.localize, "turnIntoTask")} @close=${() => ((this.taskFor = null), (this.error = ""))}>
            <form @submit=${this.makeTask}>
              <h2>${t(this.localize, "turnIntoTask")}</h2>
              <label>${t(this.localize, "taskTitle")}<input class="input" name="title" required .value=${this.taskFor.text.slice(0, 200)} /></label>
              <label>${t(this.localize, "project")}<select class="input" name="project" required>${this.projects.map((p) => html`<option value=${p.id}>${p.name}</option>`)}</select></label>
              <label>${t(this.localize, "assignee")}<input class="input" name="assignee" type="email" placeholder=${t(this.localize, "address")} /></label>
              <label>${t(this.localize, "due")}<input class="input" name="due" type="datetime-local" /></label>
              ${this.projects.length ? nothing : html`<p class="error">${t(this.localize, "noProjects")}</p>`}
              ${this.error ? html`<p class="error" role="alert">${this.error}</p>` : nothing}
              <div class="row"><button type="button" class="button" @click=${() => (this.taskFor = null)}>${t(this.localize, "cancel")}</button> <button class="button primary" ?disabled=${!this.projects.length}>${t(this.localize, "create")}</button></div>
            </form>
          </dialog>`
        : nothing}
      ${this.files
        ? html`<dialog class="modal" aria-label=${t(this.localize, "fromDrive")} @close=${() => (this.files = null)}>
            <form @submit=${(e: Event) => e.preventDefault()}>
              <h2>${t(this.localize, "fromDrive")}</h2>
              <ul>${this.files.map((f) => html`<li><button type="button" class="button wide" @click=${() => this.sendFile(f.id)}>${f.name}</button></li>`)}</ul>
              ${this.files.length ? nothing : html`<p class="muted">${t(this.localize, "noFiles")}</p>`}
              <button type="button" class="button" @click=${() => (this.files = null)}>${t(this.localize, "cancel")}</button>
            </form>
          </dialog>`
        : nothing}`;
  }

  /** What had focus before a dialog opened. */
  private opener: HTMLElement | null = null;

  override updated(): void {
    // A dialog that just appeared opens as a modal: focus moves into it,
    // the page behind is inert and Escape closes it.
    const shown = this.renderRoot.querySelectorAll<HTMLDialogElement>("dialog.modal");
    for (const d of shown) {
      if (d.open) continue;
      this.opener ??= deepFocus();
      d.showModal();
    }
    // Closed by a button, not by Escape: focus goes back where it was.
    if (!shown.length && this.opener) {
      const back = this.opener;
      this.opener = null;
      if (back.isConnected) back.focus();
    }
  }

  override willUpdate(): void {
    // Phone-sized screens show one pane: the attribute says which (CSS).
    this.toggleAttribute("detail", this.detail && !!this.current);
    this.toggleAttribute("threaded", !!this.thread);
  }

  /** On a phone: back from the room to the list. */
  private back(): void {
    this.detail = false;
    this.thread = null;
  }

  override render() {
    return html`${this.page()}${this.askDialog()}`;
  }

  private page() {
    const room = this.room();
    const channels = this.rooms.filter((r) => r.kind !== "direct");
    const directs = this.rooms.filter((r) => r.kind === "direct");
    const typing = (this.current && this.typing[this.current]) || [];
    const root = this.threadMessages.find((m) => m.id === this.thread);
    const replies = this.threadMessages.filter((m) => m.id !== this.thread);
    const joinedCount = this.members.filter((m) => m.state === "join").length;
    const roomItem = (r: RoomItem) =>
      html`<button class="room ${r.unread ? "unread" : ""}" aria-current=${r.id === this.current ? "true" : "false"} @click=${() => this.open(r.id)}>
        ${r.kind === "direct" ? this.avatar(r.with?.[0] ?? r.id) : html`<span class="hash" aria-hidden="true">${r.kind === "private" ? "🔒" : "#"}</span>`}
        <span class="room-name">${this.roomName(r)}</span>
        ${r.state === "invite" ? html`<small class="muted">${t(this.localize, "invited")}</small>` : r.unread ? html`<span class="badge" aria-label=${t(this.localize, "unread", { count: r.unread })}>${r.unread}</span>` : nothing}
      </button>`;
    return html`<aside class="rooms" aria-label=${t(this.localize, "rooms")}>
        <div class="head"><h2 class="title">${t(this.localize, "chat")}</h2><button class="icon" aria-label=${t(this.localize, "newRoomOrMessage")} @click=${() => this.startNew("room")}>
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M12 5v14M5 12h14" /></svg>
        </button></div>
        <h3>${t(this.localize, "channels")}</h3>
        ${channels.map(roomItem)}
        <button class="room" @click=${this.browse}><span class="hash" aria-hidden="true">+</span>${t(this.localize, "browseChannels")}</button>
        <h3>${t(this.localize, "directMessages")}</h3>
        ${directs.map(roomItem)}
        <button class="room" @click=${() => this.startNew("direct")}><span class="hash" aria-hidden="true">+</span>${t(this.localize, "newDirect")}</button>
      </aside>
      <main>
        ${room
          ? html`<header>
                <button class="icon back" aria-label=${t(this.localize, "back")} @click=${this.back}>${backArrow}</button>
                <div class="title">
                  <h1>${room.kind === "direct" ? this.roomName(room) : `# ${room.name}`}</h1>
                  <p class="sub">
                    ${room.topic ? html`<span class="topic">${room.topic}</span><span aria-hidden="true"> · </span>` : nothing}<span>${t(this.localize, "people", { count: joinedCount })}</span>${room.encrypted
                      ? html`<span aria-hidden="true"> · </span><span class="e2e">${lockIcon} ${t(this.localize, "endToEnd")}</span>`
                      : nothing}
                  </p>
                </div>
                ${room.label ? html`<span class="label">${room.label.toUpperCase()}</span>` : nothing}
                ${room.encrypted && this.devicesUnchecked
                  ? html`<span role="status" class="unchecked">⚠ ${t(this.localize, "devicesUnchecked")}</span>`
                  : nothing}
                ${room.encrypted && this.unverified.length
                  ? html`<span role="status"><button class="unverified" title=${this.unverified.map((d) => `${this.people[d.user]?.name ?? d.user} · ${d.device}`).join("\n")} @click=${() => (this.unverifiedOpen = true)}>⚠ ${t(this.localize, "unverifiedDevices", { count: this.unverified.length })}</button></span>`
                  : nothing}
                <div class="tools">
                  ${room.encrypted ? html`<button class="button" @click=${() => void this.openRecovery()}>${t(this.localize, "recovery")}</button>` : nothing}
                  ${this.callsInstalled && room.state === "join" && !room.encrypted
                    ? html`<a class="button primary" href=${`/calls?room=${encodeURIComponent(room.id)}`}>${this.inCall ? t(this.localize, "joinCall", { count: this.inCall }) : t(this.localize, "startCall")}</a>`
                    : nothing}
                  <button class="icon" aria-label=${t(this.localize, "roomDetails")} aria-haspopup="dialog" aria-expanded=${this.detailsOpen ? "true" : "false"} @click=${() => ((this.error = ""), (this.detailsOpen = true))}>${infoIcon}</button>
                </div>
              </header>
              <section class="feed" aria-label=${t(this.localize, "messages")}>
                ${room.state === "invite"
                  ? html`<div class="empty"><p>${t(this.localize, "youAreInvited")}</p><button class="button primary" @click=${() => this.join(room.id)}>${t(this.localize, "join")}</button></div>`
                  : this.messages.map((m) => this.message(m))}
              </section>
              <div>
                <p class="typing" aria-live="polite">${typing.length ? t(this.localize, "typing", { who: typing.map((w) => this.name(w)).join(", ") }) : ""}</p>
                ${room.state === "join"
                  ? html`<form class="compose" @submit=${(e: Event) => this.send(e)}>
                      ${room.encrypted
                        ? nothing
                        : html`<button type="button" class="icon plain" aria-label=${t(this.localize, "attach")} ?disabled=${!!this.uploading} @click=${() => this.renderRoot.querySelector<HTMLInputElement>("input.picker")?.click()}>${clipIcon}</button>
                            <input class="picker" type="file" tabindex="-1" aria-hidden="true" @change=${this.attach} />
                            <button type="button" class="icon plain" aria-label=${t(this.localize, "fromDrive")} @click=${this.pickFile}>${driveIcon}</button>`}
                      <textarea rows="1" aria-label=${t(this.localize, "messageTo", { room: this.roomName(room) })} placeholder=${t(this.localize, "messageTo", { room: room.kind === "direct" ? this.roomName(room) : `# ${room.name}` })} @keydown=${this.keydown}></textarea>
                      <button class="icon send" aria-label=${t(this.localize, "send")}>${sendIcon}</button>
                    </form>`
                  : nothing}
                ${this.uploading ? html`<p class="note uploading" role="status">${t(this.localize, "uploading", { name: this.uploading })}</p>` : nothing}
                ${this.error && !this.detailsOpen && !this.creating ? html`<p class="error compose-error" role="alert">${this.error}</p>` : nothing}
              </div>`
          : this.roomsFailed
            ? html`<div class="empty"><p class="error" role="alert">${this.roomsFailed}</p><button class="button primary" @click=${() => void this.openFirst()}>${t(this.localize, "tryAgain")}</button></div>`
            : html`<div class="empty"><p>${t(this.localize, "noRoom")}</p><button class="button primary" @click=${() => this.startNew("room")}>${t(this.localize, "newRoomOrMessage")}</button></div>`}
      </main>
      ${this.thread
        ? html`<aside class="thread" aria-label=${t(this.localize, "thread")}>
            <header>
              <button class="icon back" aria-label=${t(this.localize, "back")} @click=${() => (this.thread = null)}>${backArrow}</button>
              <h2>${t(this.localize, "threadReplies", { count: replies.length })}</h2>
              <button class="icon plain close" aria-label=${t(this.localize, "closeThread")} @click=${() => (this.thread = null)}>×</button>
            </header>
            <div class="list">
              ${root ? html`<p class="excerpt">${this.name(root.sender).split(" ")[0]}: ${this.excerpt(root)}</p>` : nothing}
              ${replies.map((m) => this.message(m, true))}
            </div>
            ${room?.state === "join"
              ? html`<form @submit=${(e: Event) => this.send(e, this.thread!)}>
                  <textarea class="input" rows="2" aria-label=${t(this.localize, "replyToThread")} placeholder=${t(this.localize, "replyInThread")} @keydown=${this.keydown}></textarea>
                  <div class="row">
                    ${room?.encrypted ? nothing : html`<label><input type="checkbox" class="decision" /> ${t(this.localize, "recordAsDecision")}</label>`}
                    <button class="button primary">${t(this.localize, "reply")}</button>
                  </div>
                </form>`
              : nothing}
          </aside>`
        : nothing}
      ${this.dialogs()}`;
  }

  /** The start of a thread's first message, for the thread's head. */
  private excerpt(m: Message): string {
    if (m.deleted) return t(this.localize, "deleted");
    if (m.locked) return t(this.localize, "cannotRead");
    const text = m.text.replace(/\s+/g, " ").trim();
    return text.length > 90 ? `${text.slice(0, 90).trimEnd()}…` : text;
  }
}
