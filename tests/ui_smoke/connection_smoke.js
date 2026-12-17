/* Pairing handoff is origin-bound and checked, never a simulated ready state. */
"use strict";
const assert = require("assert/strict");
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const store = new Map();
const nodes = new Map();
const context = {
  window: { SCRIPTSENTRY_API: "https://workspace.example" },
  location: { origin: "https://workspace.example", href: "https://workspace.example/tool/", protocol: "https:", hostname: "workspace.example" },
  sessionStorage: { getItem: key => store.get(key) || null, setItem: (key, value) => store.set(key, value), removeItem: key => store.delete(key) },
  URL, AbortController, setTimeout, clearTimeout,
  backendConnected: false, backendChecked: false, lastHealth: null,
  svgIcon: () => "", maybeRunPendingTransfer() {},
  $(selector) {
    if (!nodes.has(selector)) nodes.set(selector, { hidden: true, dataset: {}, classList: { add() {}, remove() {} }, setAttribute() {}, addEventListener() {} });
    return nodes.get(selector);
  },
};
context.window.location = context.location;
vm.createContext(context);
vm.runInContext(fs.readFileSync(path.join(__dirname, "../../webui/src/app/02-connection.js"), "utf8"), context);
store.set("scriptsentry_token", "fixture-origin-pairing");
assert.equal(context.apiToken(), "fixture-origin-pairing");
context.window.SCRIPTSENTRY_API = "https://different-engine.example";
assert.equal(context.apiToken(), "", "assessment pairing must not leak to a different origin");
context.setApiToken("fixture-remote-pairing");
assert.equal(store.get("scriptsentry_token"), "fixture-origin-pairing");
assert.equal(context.apiToken(), "fixture-remote-pairing");
context.setApiToken("");
context.window.SCRIPTSENTRY_API = "https://workspace.example";
context.setApiToken("fixture-new-origin-pairing");
assert.equal(store.get("scriptsentry_token"), "fixture-new-origin-pairing");
context.setApiToken("");
assert.equal(context.apiToken(), "");
let probeOk = false;
const requests = [];
context.fetch = async (url, options) => {
  requests.push({ url, options });
  return url.endsWith("/api/health")
    ? { ok: true, json: async () => ({ auth_required: true, runtime_evidence: {} }) }
    : { ok: probeOk };
};
(async () => {
  assert.equal(await context.checkBackend(), false);
  assert.match(nodes.get("#cap-runtime").innerHTML, /Engine is running — pair it/);
  assert.doesNotMatch(nodes.get("#cap-runtime").innerHTML, /Start the engine first/);
  store.set("scriptsentry_token", "fixture-origin-pairing");
  assert.equal(await context.checkBackend(), false, "a token's presence is not verification");
  probeOk = true;
  assert.equal(await context.checkBackend(), true);
  const probe = requests.find(request => request.url.includes("/api/history"));
  assert.equal(probe.options.headers["X-ScriptSentry-Token"], "fixture-origin-pairing");
  assert.match(nodes.get("#engine-status-text").textContent, /connected/);
  console.log("Connection contract passed: same-origin handoff, remote isolation, token verification and truthful unpaired status.");
})().catch(error => { console.error(error); process.exitCode = 1; });
