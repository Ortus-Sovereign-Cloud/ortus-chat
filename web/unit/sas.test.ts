// The emoji of Matrix's SAS (src/verify.ts): 64 of them, each with the
// English name the specification gives it, in the specification's order.
// Run by Node 23.5 or later (it strips the types): `npm test`.
import { registerHooks } from "node:module";
import assert from "node:assert/strict";
import { test } from "node:test";

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier.startsWith("./") && specifier.endsWith(".js") && context.parentURL?.includes("/src/"))
      return nextResolve(specifier.replace(/\.js$/, ".ts"), context);
    return nextResolve(specifier, context);
  },
});

const { EMOJI, EMOJI_NAMES } = await import("../src/verify.ts");

test("every SAS emoji has the specification's name, in its order", () => {
  assert.equal(EMOJI.length, 64);
  assert.equal(EMOJI_NAMES.length, 64);
  assert.equal(new Set(EMOJI_NAMES).size, 64);
  // Spot checks against sas-emoji.json.
  assert.deepEqual([EMOJI[0], EMOJI_NAMES[0]], ["🐶", "Dog"]);
  assert.deepEqual([EMOJI[34], EMOJI_NAMES[34]], ["🔧", "Spanner"]);
  assert.deepEqual([EMOJI[36], EMOJI_NAMES[36]], ["👍", "Thumbs Up"]);
  assert.deepEqual([EMOJI[53], EMOJI_NAMES[53]], ["✈️", "Aeroplane"]);
  assert.deepEqual([EMOJI[56], EMOJI_NAMES[56]], ["⚽", "Ball"]);
  assert.deepEqual([EMOJI[63], EMOJI_NAMES[63]], ["📌", "Pin"]);
});
