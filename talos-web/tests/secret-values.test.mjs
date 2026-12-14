// Run: node --test talos-web/tests/
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { UI } from "../static/js/ui.js";

const locale = (lang) => JSON.parse(readFileSync(new URL(`../static/js/locales/${lang}.json`, import.meta.url), "utf8"));

test("a multi-value list stays in memory so the card can keep it expanded", () => {
  assert.equal(UI.keepsDecryptedValues('"alpha-1","bravo-2","charlie-3"'), true);
});

test("a single value is not kept in memory between reveals", () => {
  assert.equal(UI.keepsDecryptedValues("correct horse battery staple"), false);
  assert.equal(UI.keepsDecryptedValues("s3cr3t-only-one"), false);
});

test("an empty secret is not kept in memory", () => {
  assert.equal(UI.keepsDecryptedValues(""), false);
  assert.equal(UI.keepsDecryptedValues("   "), false);
});

test("per-value controls have their own labels in every locale", () => {
  for (const lang of ["en", "es"]) {
    const l = locale(lang);
    assert.ok(l.reveal_value, `${lang}.reveal_value`);
    assert.ok(l.copy_value, `${lang}.copy_value`);
  }
});
