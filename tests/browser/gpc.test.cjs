"use strict";
// Document-realm regression tests, not a Chrome wire/worker qualification.
const test = require("node:test"), assert = require("node:assert/strict");
const fs = require("node:fs"), path = require("node:path"), vm = require("node:vm");
const source = fs.readFileSync(path.join(__dirname, "../../browser/page-gpc.js"), "utf8");
function realm(setup = "") {
  const ctx = vm.createContext({});
  // Map's native size getter provides a genuine VM platform-brand stand-in.
  // Actual Navigator and cross-realm behavior is qualified in real Chrome.
  vm.runInContext("class Navigator extends Map {}\nObject.defineProperty(Navigator.prototype,'userAgent',{get:Object.getOwnPropertyDescriptor(Map.prototype,'size').get,configurable:true});\nglobalThis.Navigator = Navigator; globalThis.navigator = new Navigator();\n" + setup, ctx);
  return ctx;
}
const evaluate = (ctx, code) => vm.runInContext(code, ctx);

test("GPC supplies a document fallback without changing unrelated navigator values", () => {
  const ctx = realm("navigator.doNotTrack = '1'; navigator.hardwareConcurrency = 8;");
  evaluate(ctx, source);
  assert.equal(evaluate(ctx, "navigator.globalPrivacyControl"), true);
  assert.equal(evaluate(ctx, "navigator.doNotTrack"), "1");
  assert.equal(evaluate(ctx, "navigator.hardwareConcurrency"), 8);
  assert.equal(evaluate(ctx, "Object.hasOwn(navigator, 'globalPrivacyControl')"), false);
  assert.equal(evaluate(ctx, "Object.getOwnPropertyDescriptor(Navigator.prototype, 'globalPrivacyControl').enumerable"), true);
  assert.equal(evaluate(ctx, "Object.getOwnPropertyDescriptor(Navigator.prototype, 'globalPrivacyControl').set"), undefined);
});

const nativeAccessor = (body, configurable = true) => realm(`globalThis.reads = 0; Object.defineProperty(Navigator.prototype, 'globalPrivacyControl', {get() { reads++; ${body} }, configurable: ${configurable}, enumerable: true}); globalThis.original = Object.getOwnPropertyDescriptor(Navigator.prototype, 'globalPrivacyControl').get;`);

test("a native accessor that already reads true is kept, read once", () => {
  const ctx = nativeAccessor("return true;");
  evaluate(ctx, source);
  assert.equal(evaluate(ctx, "reads"), 1);
  assert.equal(evaluate(ctx, "Object.getOwnPropertyDescriptor(Navigator.prototype, 'globalPrivacyControl').get === original"), true);
  assert.equal(evaluate(ctx, "navigator.globalPrivacyControl"), true);
});

test("Chrome's native accessor reading false is replaced, so scripts agree with Sec-GPC: 1", () => {
  const ctx = nativeAccessor("return false;");
  evaluate(ctx, source);
  assert.equal(evaluate(ctx, "Object.getOwnPropertyDescriptor(Navigator.prototype, 'globalPrivacyControl').get === original"), false);
  assert.equal(evaluate(ctx, "navigator.globalPrivacyControl"), true);
  assert.equal(evaluate(ctx, "Object.hasOwn(navigator, 'globalPrivacyControl')"), false);
  assert.equal(evaluate(ctx, "Object.getOwnPropertyDescriptor(Navigator.prototype, 'globalPrivacyControl').enumerable"), true);
  assert.equal(evaluate(ctx, "Object.getOwnPropertyDescriptor(Navigator.prototype, 'globalPrivacyControl').set"), undefined);
});

test("a false accessor that cannot be replaced, a throwing getter and non-boolean values are preserved", () => {
  const locked = nativeAccessor("return false;", false);
  assert.doesNotThrow(() => evaluate(locked, source));
  assert.equal(evaluate(locked, "Object.getOwnPropertyDescriptor(Navigator.prototype, 'globalPrivacyControl').get === original"), true);
  assert.equal(evaluate(locked, "navigator.globalPrivacyControl"), false);
  const throwing = nativeAccessor("throw new TypeError('Illegal invocation');");
  assert.doesNotThrow(() => evaluate(throwing, source));
  assert.equal(evaluate(throwing, "Object.getOwnPropertyDescriptor(Navigator.prototype, 'globalPrivacyControl').get === original"), true);
  for (const value of ["undefined", "0", "'false'"]) {
    const odd = nativeAccessor(`return ${value};`);
    evaluate(odd, source);
    assert.equal(evaluate(odd, "Object.getOwnPropertyDescriptor(Navigator.prototype, 'globalPrivacyControl').get === original"), true, value);
  }
  const data = realm("Object.defineProperty(Navigator.prototype, 'globalPrivacyControl', {value: false, configurable: true});");
  evaluate(data, source);
  assert.equal(evaluate(data, "navigator.globalPrivacyControl"), false, "a data property is not Chrome's accessor");
});

test("a property inherited from above Navigator.prototype is preserved", () => {
  const ctx = realm("Object.defineProperty(Object.prototype, 'globalPrivacyControl', {value: false, configurable: true});");
  evaluate(ctx, source);
  assert.equal(evaluate(ctx, "Object.hasOwn(Navigator.prototype, 'globalPrivacyControl')"), false);
});

test("an existing navigator own property is preserved without adding a misleading prototype fallback", () => {
  const ctx = realm("Object.defineProperty(navigator, 'globalPrivacyControl', {value: false, configurable: false});");
  evaluate(ctx, source);
  assert.equal(evaluate(ctx, "navigator.globalPrivacyControl"), false);
  assert.equal(evaluate(ctx, "Object.hasOwn(Navigator.prototype, 'globalPrivacyControl')"), false);
});

test("frozen prototypes, missing document Navigator and re-injection fail safely", () => {
  const frozen = realm("Object.freeze(Navigator.prototype);");
  assert.doesNotThrow(() => evaluate(frozen, source));
  assert.equal(evaluate(frozen, "'globalPrivacyControl' in navigator"), false);
  const worker = vm.createContext({});
  evaluate(worker, "class WorkerNavigator {} globalThis.WorkerNavigator = WorkerNavigator; globalThis.navigator = new WorkerNavigator();");
  assert.doesNotThrow(() => evaluate(worker, source));
  assert.equal(evaluate(worker, "'globalPrivacyControl' in navigator"), false, "a document script must not claim worker coverage");
  const twice = realm(); evaluate(twice, source);
  evaluate(twice, "globalThis.first = Object.getOwnPropertyDescriptor(Navigator.prototype, 'globalPrivacyControl').get;");
  evaluate(twice, source);
  assert.equal(evaluate(twice, "Object.getOwnPropertyDescriptor(Navigator.prototype, 'globalPrivacyControl').get === first"), true);
});

test("GPC fallback validates receivers through the captured native brand getter", () => {
  const ctx = realm(); evaluate(ctx, source);
  for (const receiver of ["{}", "null", "undefined", "Navigator.prototype", "Object.create(Navigator.prototype)"]) {
    assert.throws(() => evaluate(ctx, `Reflect.apply(Object.getOwnPropertyDescriptor(Navigator.prototype,'globalPrivacyControl').get,${receiver},[])`), /incompatible|Illegal|called on/i);
  }
  assert.equal(evaluate(ctx, "Object.getOwnPropertyDescriptor(Navigator.prototype,'globalPrivacyControl').get.call(navigator)"), true);
  const absent = realm("delete Navigator.prototype.userAgent;");
  evaluate(absent, source);
  assert.equal(evaluate(absent, "'globalPrivacyControl' in navigator"), false, "without a genuine brand getter, no unbranded replacement is installed");
});

test("a Boolean-bound accessor is not mistaken for a branded native GPC getter", () => {
  const ctx = realm("Object.defineProperty(Navigator.prototype,'globalPrivacyControl',{get:Boolean.bind(null,false),configurable:true});");
  evaluate(ctx, source);
  assert.equal(evaluate(ctx, "navigator.globalPrivacyControl"), true);
  assert.throws(() => evaluate(ctx, "Object.getOwnPropertyDescriptor(Navigator.prototype,'globalPrivacyControl').get.call({})"), /incompatible|Illegal|called on/i);
});
