// Run: node --test talos-extension/tests/
// Loads content/content.js in a VM with a minimal DOM stub and checks how
// classifyCredentialForm sorts the forms the capture flow sees.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const SRC = readFileSync(new URL("../content/content.js", import.meta.url), "utf8");

// Callable, chainable no-op for every browser API touched at load; its
// promises never settle, so async startup work just stays pending.
const anything = () =>
  new Proxy(function () {}, {
    get: (_t, k) => (k === "then" ? () => anything() : k === "fonts" ? undefined : k === Symbol.toPrimitive ? () => "" : anything()),
    apply: () => anything(),
    construct: () => anything(),
  });

function input({ type = "text", name = "", id = "", placeholder = "", autocomplete = "", maxLength = -1 } = {}) {
  const attrs = { autocomplete, "aria-label": "" };
  return {
    type, name, id, placeholder, autocomplete, maxLength,
    disabled: false, value: "x", dataset: {},
    getAttribute: (k) => attrs[k] ?? null,
    getBoundingClientRect: () => ({ width: 200, height: 30 }),
  };
}

function load(pathname = "/") {
  const document = anything();
  const ctx = {
    console,
    location: { host: "example.test", pathname, hash: "", search: "", href: `https://example.test${pathname}` },
    document,
    window: { getComputedStyle: () => ({ visibility: "visible", display: "block", opacity: "1" }) },
    chrome: anything(),
    MutationObserver: class { observe() {} },
    setTimeout, clearTimeout,
    requestAnimationFrame: () => 0,
  };
  ctx.window.addEventListener = () => {};
  ctx.globalThis = ctx;
  vm.createContext(ctx);
  vm.runInContext(SRC, ctx);
  assert.ok(ctx.talosContentApi?.classifyCredentialForm, "content.js must expose classifyCredentialForm");
  return ctx.talosContentApi.classifyCredentialForm;
}

const form = (...els) => ({ querySelectorAll: () => els });

test("user + password login is user_pass", () => {
  const classify = load();
  const user = input({ type: "email", name: "email", autocomplete: "username" });
  const pwd = input({ type: "password", name: "password", autocomplete: "current-password" });
  const r = classify(form(user, pwd));
  assert.equal(r.kind, "user_pass");
  assert.equal(r.secretField, pwd);
  assert.equal(r.userField, user);
});

test("password-only login is password", () => {
  const classify = load("/login");
  const pwd = input({ type: "password", name: "password", autocomplete: "current-password" });
  assert.equal(classify(form(pwd)).kind, "password");
});

test("API key form is token", () => {
  const classify = load();
  const key = input({ type: "password", name: "api_key" });
  const r = classify(form(key));
  assert.equal(r.kind, "token");
  assert.equal(r.secretField, key);
});

test("change-password form captures the new password, not the old one", () => {
  const classify = load("/settings");
  const old = input({ type: "password", name: "current_password", autocomplete: "current-password" });
  const neu = input({ type: "password", name: "new_password", autocomplete: "new-password" });
  const conf = input({ type: "password", name: "confirm_password", autocomplete: "new-password" });
  const r = classify(form(old, neu, conf));
  assert.equal(r.secretField, neu);
});

test("sign-up with username captures the new password", () => {
  const classify = load("/signup");
  const user = input({ type: "text", name: "username", autocomplete: "username" });
  const neu = input({ type: "password", name: "password", autocomplete: "new-password" });
  const r = classify(form(user, neu));
  assert.equal(r.kind, "user_pass");
  assert.equal(r.secretField, neu);
});

test("OTP form is not captured", () => {
  const classify = load("/login");
  assert.equal(classify(form(input({ name: "otp", autocomplete: "one-time-code" }))), null);
});

test("contact form is not captured", () => {
  const classify = load("/contact");
  assert.equal(classify(form(input({ name: "subject" }), input({ name: "message" }))), null);
});

test("CSRF token is not mistaken for an API token", () => {
  const classify = load();
  assert.equal(classify(form(input({ type: "text", name: "csrf_token" }))), null);
});

test("lone password outside a login page is not captured", () => {
  const classify = load("/blog");
  assert.equal(classify(form(input({ type: "password", name: "pw" }))), null);
});
