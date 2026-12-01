// pwned.js — k-anonymity lookup against Have I Been Pwned's Pwned Passwords.
// Only the first 5 characters of the password's SHA-1 hash ever leave the
// device; the match happens locally. Pure helpers are exported for tests.

export const API = "https://api.pwnedpasswords.com/range/";

/** Uppercase hex SHA-1 of a string, using the browser's (or Node's) Web Crypto. */
export async function sha1Hex(text) {
  const bytes = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-1", bytes);
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("")
    .toUpperCase();
}

/** "5BAA61E4..." -> { prefix: "5BAA6", suffix: "1E4..." } */
export function splitHash(hash) {
  if (!/^[0-9A-F]{40}$/.test(hash)) throw new Error("expected a 40-char uppercase SHA-1");
  return { prefix: hash.slice(0, 5), suffix: hash.slice(5) };
}

/**
 * Find `suffix` in a range response ("SUFFIX:COUNT" per line) and return
 * how many times it was seen. Padding lines (count 0) never match.
 */
export function countInRange(body, suffix) {
  for (const line of String(body).split(/\r?\n/)) {
    const [s, c] = line.trim().split(":");
    if (s && s.toUpperCase() === suffix) return Number.parseInt(c, 10) || 0;
  }
  return 0;
}

/** Plain-language verdict for a breach count. */
export function verdict(count) {
  if (count === 0) return { level: "safe", text: "Not found in any known breach." };
  if (count < 10) return { level: "warn", text: `Seen ${count.toLocaleString("en-US")} time${count === 1 ? "" : "s"} in breaches. Change it.` };
  return { level: "bad", text: `Seen ${count.toLocaleString("en-US")} times in breaches. Never use it.` };
}

/** Full check: hash locally, fetch the range for the prefix, match locally. */
export async function checkPassword(password, fetchImpl = fetch) {
  if (!password) throw new Error("empty password");
  const hash = await sha1Hex(password);
  const { prefix, suffix } = splitHash(hash);
  const res = await fetchImpl(API + prefix, { headers: { "Add-Padding": "true" } });
  if (!res.ok) throw new Error(`lookup failed: ${res.status}`);
  const count = countInRange(await res.text(), suffix);
  return { prefix, count, ...verdict(count) };
}
