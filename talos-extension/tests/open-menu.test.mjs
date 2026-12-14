// Run: node --test talos-extension/tests/
// Loads content/content.js in a VM with a stub DOM and checks when the inline
// box opens while the vault is sealed (block: only on the field icon).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const SRC = readFileSync(new URL("../content/content.js", import.meta.url), "utf8");

// Stub node: remembers what the script writes, anything else is a callable
// stub node. Its promises never settle, so async startup work stays pending.
function node(init = {}) {
  const store = { ...init };
  return new Proxy(function () {}, {
    get: (_t, k) => {
      if (k in store) return store[k];
      if (k === "then") return () => node();
      if (k === "fonts" || k === "shadowRoot") return undefined;
      if (k === "getBoundingClientRect") return () => ({ left: 0, top: 0, right: 200, bottom: 30, width: 200, height: 30 });
      if (k === Symbol.toPrimitive) return () => "";
      return node();
    },
    set: (_t, k, v) => { store[k] = v; return true; },
    apply: () => node(),
    construct: () => node(),
  });
}

function load() {
  const pending = [];
  const created = [];
  const shadowRoot = node({ querySelector: () => null });
  const createElement = () => {
    const el = node({ attachShadow: () => shadowRoot });
    created.push(el);
    return el;
  };
  const ctx = {
    console, setTimeout, clearTimeout,
    location: { host: "example.test", pathname: "/login", hash: "", search: "", href: "https://example.test/login" },
    document: node({ getElementById: () => null, createElement }),
    window: node({ getComputedStyle: () => ({ visibility: "visible", display: "block", opacity: "1" }), innerWidth: 1280, innerHeight: 800 }),
    chrome: {
      runtime: {
        lastError: undefined,
        getURL: (p) => `chrome-extension://test/${p}`,
        sendMessage: (msg, cb) => { if (msg.type === "MATCH") pending.push(cb); },
        onMessage: { addListener() {} },
      },
      storage: { local: { get: () => new Promise(() => {}) }, onChanged: { addListener() {} } },
    },
    MutationObserver: class { observe() {} },
    ResizeObserver: class { observe() {} disconnect() {} },
    requestAnimationFrame: () => 0,
    cancelAnimationFrame: () => {},
  };
  ctx.globalThis = ctx;
  vm.createContext(ctx);
  vm.runInContext(SRC, ctx);
  const api = ctx.talosContentApi;
  const field = node({ type: "password", name: "password", autocomplete: "current-password", disabled: false, value: "" });
  return { api, field, pending, menu: () => created.find((el) => el.className === "menu") };
}

const sealed = { ok: true, unlocked: false, matches: [] };
const tick = () => new Promise((r) => setImmediate(r));

async function menuHidden(env) {
  await tick();
  return env.menu().hidden;
}

test("sealed: focusing the field does not open the box", async () => {
  const env = load();
  const p = env.api.openMenu(env.field, { showLocked: false });
  env.pending.shift()(sealed);
  await p;
  assert.equal(await menuHidden(env), true);
});

test("sealed: clicking the field icon opens the box", async () => {
  const env = load();
  const p = env.api.openMenu(env.field);
  env.pending.shift()(sealed);
  await p;
  assert.equal(await menuHidden(env), false);
});

test("sealed: a late focus answer does not close the box the icon opened", async () => {
  const env = load();
  const onFocus = env.api.openMenu(env.field, { showLocked: false });
  const onIcon = env.api.openMenu(env.field);
  const [focusCb, iconCb] = env.pending.splice(0);
  iconCb(sealed);
  await onIcon;
  focusCb(sealed);
  await onFocus;
  assert.equal(await menuHidden(env), false);
});
