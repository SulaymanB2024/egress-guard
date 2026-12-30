import test from "node:test";
import assert from "node:assert/strict";
import {waitForBackground} from "./support/cdp.mjs";

function browserFixture({presentAfter = 1, rejection = null} = {}) {
  let calls = 0; const handlers = new Map();
  return {on: (name, callback) => handlers.set(name, callback),
    cdp: async () => {},
    evaluate: async (_, expression) => {
      if (expression.startsWith("Boolean")) return ++calls >= presentAfter;
      if (rejection) throw Error(rejection);
      return true;
    }, emit: (...args) => handlers.get("Runtime.exceptionThrown")?.(...args)};
}

test("target discovery can precede the background hook without failing readiness", async () => {
  assert.equal(await waitForBackground(browserFixture({presentAfter: 3}), "worker", {timeout: 100, step: 1}), true);
});

test("a genuine ready rejection remains an error after the hook appears", async () => {
  await assert.rejects(waitForBackground(browserFixture({rejection: "real initialization failure"}), "worker"), /real initialization failure/);
});

test("a startup exception is not mistaken for delayed readiness", async () => {
  const browser = browserFixture({presentAfter: Infinity});
  const result = waitForBackground(browser, "worker", {timeout: 20, step: 1});
  browser.emit({exceptionDetails: {text: "actual bundle startup failure"}}, "worker");
  await assert.rejects(result, /bounded wait: actual bundle startup failure/);
});
