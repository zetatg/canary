import { checkPassword } from "./pwned.js";

const $ = (id) => document.getElementById(id);
const pw = $("pw");

pw.addEventListener("input", () => {
  $("check").disabled = !pw.value;
  $("result").hidden = true; // stale result no longer matches the field
});

$("toggle").addEventListener("click", () => {
  const show = pw.type === "password";
  pw.type = show ? "text" : "password";
  $("toggle").textContent = show ? "Hide" : "Show";
  $("toggle").setAttribute("aria-label", show ? "Hide password" : "Show password");
});

$("form").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!pw.value) return;
  const btn = $("check");
  btn.disabled = true;
  btn.textContent = "Checking…";
  const result = $("result");
  try {
    const r = await checkPassword(pw.value);
    result.className = r.level;
    $("verdict").textContent = r.text;
    $("sent").textContent = `Sent to the service: only "${r.prefix}", the first 5 of 40 hash characters.`;
  } catch (err) {
    result.className = "error";
    $("verdict").textContent = `Couldn't check right now (${err.message}). Check your connection and try again.`;
    $("sent").textContent = "";
  } finally {
    result.hidden = false;
    btn.disabled = false;
    btn.textContent = "Check";
  }
});
