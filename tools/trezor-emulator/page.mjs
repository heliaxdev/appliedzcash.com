// A browser test of the hardware signing page: the simulated device, and the real device path
// with a stand-in for Trezor Connect. The stand-in signs with the simulated device of the page,
// which gives the bytes of the firmware (see run.sh).
//
// The test needs Playwright, which is not a part of this repository. Run it from a folder that
// has Playwright, with the site at BASE:
//   node /path/to/tools/trezor-emulator/page.mjs http://127.0.0.1:8080
import assert from "node:assert/strict";
import { createRequire } from "node:module";

const { chromium } = createRequire(process.cwd() + "/")("playwright");
const BASE = process.argv[2] ?? "http://127.0.0.1:8080";
const PAGE = BASE + "/patterns/hardware-signing/";
const CONNECT = "https://connect.trezor.io/";
// The account m/44'/1'/0' of the emulator with the phrase of 12 times "all", from Trezor Connect.
const ACCOUNT = {
  publicKey: "03c5fe38557afbe1584bb2ee13fe688b8b6d63be176e402b6c69f4370721b78056",
  chainCode: "ea782e5198e5b8d79b4d8440400f8d11e33a95085354b32bfa327c53d1c6d363",
};
const SAMPLE_ADDRESS = "tmMgETo24z5ips2NxveP4V2RDTHj9bTyErz";

const STAND_IN = `
  // The address of this script is the address of Trezor Connect. Thus, the import names the site.
  const demo = import(location.origin + "/scripts/wasm.js").then((module) => module.loadDemo());
  window.TrezorConnect = {
    init: async (options) => {
      await recordCall("init", options);
      if (window.failInit) { window.failInit = false; throw new Error("init failed"); }
    },
    getPublicKey: async (params) => {
      await recordCall("getPublicKey", params);
      return { success: true, payload: ${JSON.stringify(ACCOUNT)} };
    },
    signTransaction: async (params) => {
      await recordCall("signTransaction", params);
      if (window.cancelOnDevice) return { success: false, payload: { error: "Cancelled" } };
      const signed = (await demo).trezor_sim_sign(JSON.stringify(params));
      return { success: true, payload: { signatures: signed.signatures, serializedTx: signed.serialized_tx } };
    },
  };`;

const browser = await chromium.launch();
const text = (page, selector) => page.locator(selector).innerText();
const until = (page, selector, part) => page.waitForFunction(([s, p]) => document.querySelector(s).textContent.includes(p), [selector, part]);

async function open({ contact, failInit = false }) {
  const page = await browser.newPage({ viewport: { width: 1280, height: 1700 } });
  const log = { errors: [], external: [], calls: [], scripts: 0 };
  page.on("console", (message) => { if (message.type() === "error") log.errors.push(message.text()); });
  page.on("pageerror", (error) => log.errors.push(String(error)));
  page.on("request", (request) => { if (!request.url().startsWith(BASE)) log.external.push(request.url()); });
  await page.exposeFunction("recordCall", (name, params) => { log.calls.push([name, params]); });
  if (failInit) await page.addInitScript(() => { window.failInit = true; });
  if (contact) {
    await page.route("**/scripts/hardware-signing.js", async (route) => {
      const body = await (await route.fetch()).text();
      assert.ok(body.includes('const CONNECT_CONTACT = "";'), "the contact address of the page is not empty");
      await route.fulfill({ contentType: "text/javascript", body: body.replace('const CONNECT_CONTACT = "";', 'const CONNECT_CONTACT = "check@example.test";') });
    });
  }
  await page.route(CONNECT + "**", (route) => { log.scripts += 1; return route.fulfill({ contentType: "text/javascript", body: STAND_IN }); });
  await page.goto(PAGE);
  await page.waitForFunction(() => !document.querySelector("#simulator-input").disabled);
  return { page, log };
}

const cases = [];
const test = (name, run) => cases.push([name, run]);

test("the simulated device: sign, changed request, cancel, and no request to a different site", async () => {
  const { page, log } = await open({ contact: false });
  assert.equal(await page.isVisible("#real-device"), false);
  assert.equal(await page.isVisible("#sign-button"), false);
  assert.match(await text(page, "#device-values"), new RegExp(`Recipient #1\\s+${SAMPLE_ADDRESS}`));
  await page.click("#confirm-button");
  assert.match(await text(page, "#finish-result"), /Each signature is correct/);
  assert.match(await text(page, "#finish-values"), /The same bytes as the transaction of the app/);
  await page.check("#change-input");
  await page.click("#confirm-button");
  assert.match(await text(page, "#finish-result"), /The app refuses the signatures/);
  await page.uncheck("#change-input");
  await page.click("#cancel-button");
  assert.match(await text(page, "#device-result"), /gave no signature/);
  assert.deepEqual(log.external, []);
  assert.deepEqual(log.errors, []);
});

test("the real device with no contact address: the page says why, and loads nothing", async () => {
  const { page, log } = await open({ contact: false });
  await page.uncheck("#simulator-input");
  await until(page, "#key-result", "no contact address");
  assert.equal(await text(page, "#step-device"), "2. The Trezor shows the request");
  assert.equal(await page.isVisible("#confirm-button"), false);
  assert.equal(await page.isDisabled("#sign-button"), true);
  await page.click("#key-button");
  await until(page, "#key-result", "no contact address");
  assert.deepEqual(log.external, []);
  await page.check("#simulator-input");
  await page.click("#confirm-button");
  assert.match(await text(page, "#finish-result"), /Each signature is correct/);
  assert.deepEqual(log.errors, []);
});

test("the real device: key, sign, changed request, cancel", async () => {
  const { page, log } = await open({ contact: true });
  await page.uncheck("#simulator-input");
  // The page loads Trezor Connect at once, before a press of a button.
  await page.waitForFunction(() => Boolean(window.TrezorConnect));
  assert.equal(log.scripts, 1);
  // No signing before the page has the key of the device.
  assert.equal(await page.isDisabled("#sign-button"), true);
  assert.match(await text(page, "#device-result"), /Read the key of the Trezor first/);
  await page.click("#key-button");
  await until(page, "#key-result", "now has the keys");
  assert.equal(await page.isDisabled("#sign-button"), false);
  await page.click("#sign-button");
  await until(page, "#finish-result", "Each signature is correct");
  assert.match(await text(page, "#finish-values"), /The same bytes as the transaction of the app/);
  const init = log.calls.find(([name]) => name === "init")[1];
  assert.deepEqual(Object.keys(init.manifest).sort(), ["appName", "appUrl", "email"]);
  assert.deepEqual(log.calls.find(([name]) => name === "getPublicKey")[1], { path: "m/44'/1'/0'", coin: "taz" });
  const sent = log.calls.find(([name]) => name === "signTransaction")[1];
  assert.deepEqual(Object.keys(sent).sort(), ["branchId", "coin", "expiry", "inputs", "locktime", "outputs", "version", "versionGroupId"]);
  assert.equal(sent.version, 5);
  assert.equal(sent.outputs[0].address, SAMPLE_ADDRESS);
  await page.check("#change-input");
  await page.click("#sign-button");
  await until(page, "#finish-result", "The app refuses the signatures");
  await page.uncheck("#change-input");
  await page.evaluate(() => { window.cancelOnDevice = true; });
  await page.click("#sign-button");
  await until(page, "#device-result", "The device gave no signature. The answer of Trezor Connect is: Cancelled");
  assert.equal(await text(page, "#finish-result"), "");
  assert.deepEqual([...new Set(log.external)].map((url) => new URL(url).origin), [new URL(CONNECT).origin]);
  assert.deepEqual(log.errors, []);
});

test("the real device after a failed start: the next press does not add the script again", async () => {
  const { page, log } = await open({ contact: true, failInit: true });
  await page.uncheck("#simulator-input");
  await until(page, "#key-result", "init failed");
  await page.click("#key-button");
  await until(page, "#key-result", "now has the keys");
  assert.equal(log.scripts, 1);
  assert.equal(await page.locator(`script[src^="${CONNECT}"]`).count(), 1);
  assert.equal(log.calls.filter(([name]) => name === "init").length, 2);
});

let failed = 0;
for (const [name, run] of cases) {
  try {
    await run();
    console.log(`pass  ${name}`);
  } catch (error) {
    failed += 1;
    console.log(`FAIL  ${name}\n      ${String(error.message).split("\n")[0]}`);
  }
}
await browser.close();
process.exit(failed ? 1 : 0);
