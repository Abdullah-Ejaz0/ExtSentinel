// Structural and security checks of the extension package. Run: npm test (in extension/)

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const manifest = JSON.parse(readFileSync(join(ROOT, "manifest.json"), "utf8"));

function walk(dir, ext) {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return walk(path, ext);
    return path.endsWith(ext) ? [path] : [];
  });
}

const sourceFiles = walk(join(ROOT, "src"), ".js");
const htmlFiles = walk(join(ROOT, "src"), ".html");

test("manifest is Manifest V3 with the expected entry points", () => {
  assert.equal(manifest.manifest_version, 3);
  assert.match(manifest.version, /^\d+\.\d+\.\d+$/);
  assert.equal(manifest.background.type, "module");
});

test("permissions stay minimal (a change here must be deliberate)", () => {
  assert.deepEqual([...manifest.permissions].sort(), ["alarms", "management", "notifications", "storage"]);
  for (const host of manifest.host_permissions) {
    // only the backend on this computer (any port): the list of extensions must not leave the machine
    assert.match(host, /^http:\/\/(localhost|127\.0\.0\.1)\/\*$/, `unexpected host permission ${host}`);
  }
  assert.equal(manifest.content_scripts, undefined, "ExtSentinel must not inject into web pages");
});

test("extension pages forbid remote and inline scripts", () => {
  const csp = manifest.content_security_policy.extension_pages;
  assert.match(csp, /script-src 'self'(;|$)/);
  assert.match(csp, /object-src 'none'/);
});

test("every file the manifest names exists", () => {
  const paths = [
    manifest.background.service_worker,
    manifest.action.default_popup,
    manifest.options_ui.page,
    ...Object.values(manifest.icons),
    ...Object.values(manifest.action.default_icon),
  ];
  for (const p of paths) assert.ok(existsSync(join(ROOT, p)), `missing ${p}`);
});

test("every script, stylesheet and image an HTML page loads exists, and none is inline or remote", () => {
  for (const file of htmlFiles) {
    const html = readFileSync(file, "utf8");
    assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)[^>]*>/, `${relative(ROOT, file)} has an inline script`);
    assert.doesNotMatch(html, /\son[a-z]+=/i, `${relative(ROOT, file)} has an inline event handler`);
    for (const [, ref] of html.matchAll(/(?:src|href)="([^"]+)"/g)) {
      assert.doesNotMatch(ref, /^(https?:)?\/\//, `${relative(ROOT, file)} loads remote ${ref}`);
      assert.ok(existsSync(join(dirname(file), ref)), `${relative(ROOT, file)} references missing ${ref}`);
    }
  }
});

test("no unsafe HTML or code-execution APIs in the source", () => {
  const unsafe = [
    [/\.(innerHTML|outerHTML)\s*=/, "assigning HTML"],
    [/insertAdjacentHTML\s*\(/, "insertAdjacentHTML"],
    [/document\.write/, "document.write"],
    [/\beval\s*\(/, "eval"],
    [/new\s+Function\s*\(/, "new Function"],
  ];
  for (const file of sourceFiles) {
    const code = readFileSync(file, "utf8");
    for (const [pattern, what] of unsafe) {
      assert.doesNotMatch(code, pattern, `${relative(ROOT, file)} uses ${what}; build DOM with lib/dom.js`);
    }
  }
});

test("every JavaScript file has valid syntax", () => {
  for (const file of sourceFiles) {
    execFileSync(process.execPath, ["--check", file], { stdio: "pipe" });
  }
});
