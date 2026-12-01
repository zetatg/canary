// Run with: node --test
import { test } from "node:test";
import assert from "node:assert/strict";
import { sha1Hex, splitHash, countInRange, verdict, checkPassword, API } from "../pwned.js";

const PASSWORD_HASH = "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"; // SHA-1("password")

test("sha1Hex matches the known hash, including non-ASCII", async () => {
  assert.equal(await sha1Hex("password"), PASSWORD_HASH);
  assert.match(await sha1Hex("пароль"), /^[0-9A-F]{40}$/);
});

test("splitHash gives a 5-char prefix", () => {
  assert.deepEqual(splitHash(PASSWORD_HASH), { prefix: "5BAA6", suffix: PASSWORD_HASH.slice(5) });
  assert.throws(() => splitHash("abc"));
});

test("countInRange finds the suffix and ignores padding", () => {
  const body = "0018A45C4D1DEF81644B54AB7F969B88D65:10\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824\r\nFFFFF00000000000000000000000000000:0";
  assert.equal(countInRange(body, "1E4C9B93F3F0682250B6CF8331B7EE68FD8"), 9545824);
  assert.equal(countInRange(body, "1E4C9B93F3F0682250B6CF8331B7EE68FD9"), 0);
  assert.equal(countInRange("", "X"), 0);
});

test("verdict levels", () => {
  assert.equal(verdict(0).level, "safe");
  assert.equal(verdict(1).level, "warn");
  assert.match(verdict(1).text, /1 time in/);
  assert.equal(verdict(9545824).level, "bad");
  assert.match(verdict(9545824).text, /9,545,824/);
});

test("checkPassword sends only the prefix, with padding", async () => {
  let seen;
  const fakeFetch = async (url, opts) => {
    seen = { url, opts };
    return { ok: true, text: async () => "1E4C9B93F3F0682250B6CF8331B7EE68FD8:3" };
  };
  const r = await checkPassword("password", fakeFetch);
  assert.equal(seen.url, API + "5BAA6");
  assert.equal(seen.opts.headers["Add-Padding"], "true");
  assert.ok(!seen.url.includes(PASSWORD_HASH.slice(5))); // the rest of the hash never leaves
  assert.deepEqual([r.prefix, r.count, r.level], ["5BAA6", 3, "warn"]);
});

test("checkPassword reports HTTP errors and empty input", async () => {
  await assert.rejects(checkPassword("x", async () => ({ ok: false, status: 503 })), /503/);
  await assert.rejects(checkPassword(""), /empty/);
});
