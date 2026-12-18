// A browser test of the hardware signing page: the simulated device, the real device path with
// a stand-in for Trezor Connect, and a coin on Testnet with a stand-in for the Testnet server.
// The stand-in for Trezor Connect signs with the simulated device of the page, which gives the
// bytes of the firmware (see run.sh). No test sends a request to Trezor or to a Testnet server.
//
// The test needs Playwright, which is not a part of this repository. Run it from a folder that
// has Playwright, with the site at BASE:
//   node /path/to/tools/trezor-emulator/page.mjs http://127.0.0.1:8080
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { ENDPOINT, fields, frame } from "../../scripts/testnet.js";

const { chromium } = createRequire(process.cwd() + "/")("playwright");
const BASE = process.argv[2] ?? "http://127.0.0.1:8080";
const PAGE = BASE + "/patterns/offline-signing/how-to/";
const CONNECT = "https://connect.trezor.io/";
// The account m/44'/1'/0' of the emulator with the phrase of 12 times "all", from Trezor Connect.
const ACCOUNT = {
  publicKey: "03c5fe38557afbe1584bb2ee13fe688b8b6d63be176e402b6c69f4370721b78056",
  chainCode: "ea782e5198e5b8d79b4d8440400f8d11e33a95085354b32bfa327c53d1c6d363",
};
const SAMPLE_ADDRESS = "tmMgETo24z5ips2NxveP4V2RDTHj9bTyErz";
const CONTACT = "check@example.test";
// The addresses of the account above at 0/0 and 0/1, and a coin for the stand-in of the server.
const FIRST_ADDRESS = "tmQoJ3PTXgQLaRRZZYT6xk8XtjRbr2kCqwu";
const SECOND_ADDRESS = "tmJ1xYxP8XNTtCoDgvdmQPSrxh5qZJgy65Z";
const COIN = { txid: Uint8Array.from({ length: 32 }, (_, i) => i + 1), index: 1, value: 2913320, height: 1856327 };
const TIP = 4750000;
const NU8 = "42e13092";

// The parts of a gRPC-web answer: the message, then a trailer with the status 0.
const varint = (n) => { const out = []; let v = BigInt(n); while (v > 127n) { out.push(Number(v & 127n) | 128); v >>= 7n; } out.push(Number(v)); return out; };
const ascii = (text) => [...new TextEncoder().encode(text)];
const grpc = (message) => {
  const trailer = frame(new TextEncoder().encode("grpc-status: 0\r\n"));
  trailer[0] = 0x80;
  return Buffer.concat([frame(Uint8Array.from(message)), trailer]);
};
const CORS = { "access-control-allow-origin": "*", "access-control-allow-headers": "*", "access-control-expose-headers": "grpc-status,grpc-message" };

// A stand-in for the Testnet server. It has one coin at `address`, and it records each transaction.
async function standInServer(page, address) {
  const server = { calls: [], sent: [] };
  await page.route(ENDPOINT + "/**", async (route) => {
    const request = route.request();
    if (request.method() === "OPTIONS") return route.fulfill({ status: 204, headers: CORS });
    const method = request.url().split("/").pop();
    const body = request.postDataBuffer().subarray(5);
    server.calls.push(method);
    let message;
    if (method === "GetLightdInfo") message = [0x32, 8, ...ascii(NU8), 0x38, ...varint(TIP)];
    else if (method === "GetAddressUtxos") {
      server.addresses = new TextDecoder().decode(body);
      const coin = [0x0a, 32, ...COIN.txid, 0x10, COIN.index, 0x20, ...varint(COIN.value), 0x28, ...varint(COIN.height), 0x32, address.length, ...ascii(address)];
      message = [0x0a, coin.length, ...coin];
    } else if (method === "SendTransaction") {
      server.sent.push(Buffer.from(fields(body)[1]).toString("hex"));
      message = [0x12, 2, ...ascii("ok")];
    } else if (method === "GetTransaction") message = [0x0a, 1, 0, 0x10, ...varint(TIP + 1)];
    else return route.fulfill({ status: 404, headers: CORS });
    return route.fulfill({ status: 200, headers: { ...CORS, "content-type": "application/grpc-web+proto" }, body: grpc(message) });
  });
  return server;
}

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

async function open({ failInit = false } = {}) {
  const page = await browser.newPage({ viewport: { width: 1280, height: 1700 } });
  const log = { errors: [], external: [], calls: [], scripts: 0 };
  page.on("console", (message) => { if (message.type() === "error") log.errors.push(message.text()); });
  page.on("pageerror", (error) => log.errors.push(String(error)));
  page.on("request", (request) => { if (!request.url().startsWith(BASE)) log.external.push(request.url()); });
  await page.exposeFunction("recordCall", (name, params) => { log.calls.push([name, params]); });
  if (failInit) await page.addInitScript(() => { window.failInit = true; });
  await page.route(CONNECT + "**", (route) => { log.scripts += 1; return route.fulfill({ contentType: "text/javascript", body: STAND_IN }); });
  await page.goto(PAGE);
  await page.waitForFunction(() => !document.querySelector("#simulator-input").disabled);
  return { page, log };
}

// The page starts with a real device and a coin on Testnet. These functions give the other states.
const useSimulator = (page) => page.check("#simulator-input");
const useSample = (page) => page.uncheck("#live-input");
// The user of a real device writes a contact address.
async function writeContact(page) {
  await page.fill("#contact-input", CONTACT);
  await page.locator("#contact-input").blur();
}

const cases = [];
const test = (name, run) => cases.push([name, run]);

test("the simulated device: sign, changed request, cancel, and no request to a different site", async () => {
  const { page, log } = await open();
  // The start: a real device and a coin on Testnet, an empty PCZT, and no request to a different site.
  assert.equal(await page.isChecked("#simulator-input"), false);
  assert.equal(await page.isChecked("#live-input"), true);
  assert.equal(await page.inputValue("#pczt-input"), "");
  assert.equal(await text(page, "#demo-status"), "Ready");
  assert.equal(await page.isDisabled("#sign-button"), true);
  assert.equal(await page.isDisabled("#coins-button"), true);
  assert.deepEqual(log.external, []);
  await useSimulator(page);
  await useSample(page);
  assert.equal(await page.isVisible("#real-device"), false);
  assert.equal(await page.isVisible("#live-coin"), false);
  assert.equal(await page.isVisible("#send-step"), false);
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
  const { page, log } = await open();
  await useSample(page);
  assert.equal(await text(page, "#step-device"), "2. The Trezor shows the request");
  assert.equal(await page.isVisible("#confirm-button"), false);
  assert.equal(await page.isDisabled("#sign-button"), true);
  await page.click("#key-button");
  await until(page, "#key-result", "needs a contact address");
  await page.fill("#contact-input", "no address");
  await page.click("#key-button");
  await until(page, "#key-result", "needs a contact address");
  assert.deepEqual(log.external, []);
  await useSimulator(page);
  await page.click("#confirm-button");
  assert.match(await text(page, "#finish-result"), /Each signature is correct/);
  assert.deepEqual(log.errors, []);
});

test("the real device: key, sign, changed request, cancel", async () => {
  const { page, log } = await open();
  await useSample(page);
  await writeContact(page);
  // The page loads Trezor Connect at once, before a press of a button.
  await page.waitForFunction(() => Boolean(window.TrezorConnect));
  assert.equal(log.scripts, 1);
  // No signing before the page has the key of the device.
  assert.equal(await page.isDisabled("#sign-button"), true);
  assert.match(await text(page, "#device-result"), /Read the key of the Trezor first/);
  await page.click("#key-button");
  await until(page, "#key-result", "The sample PCZT now has its keys");
  assert.equal(await page.isDisabled("#sign-button"), false);
  await page.click("#sign-button");
  await until(page, "#finish-result", "Each signature is correct");
  assert.match(await text(page, "#finish-values"), /The same bytes as the transaction of the app/);
  const init = log.calls.find(([name]) => name === "init")[1];
  assert.deepEqual(Object.keys(init.manifest).sort(), ["appName", "appUrl", "email"]);
  assert.equal(init.manifest.email, CONTACT);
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
  const { page, log } = await open({ failInit: true });
  await useSample(page);
  await writeContact(page);
  await until(page, "#key-result", "init failed");
  await page.click("#key-button");
  await until(page, "#key-result", "The sample PCZT now has its keys");
  assert.equal(log.scripts, 1);
  assert.equal(await page.locator(`script[src^="${CONNECT}"]`).count(), 1);
  assert.equal(log.calls.filter(([name]) => name === "init").length, 2);
});

test("a coin on Testnet with the simulated device: find, sign, send, and the block", async () => {
  const { page, log } = await open();
  const server = await standInServer(page, FIRST_ADDRESS);
  await useSimulator(page);
  assert.match(await text(page, "#live-values"), new RegExp(FIRST_ADDRESS));
  assert.match(await text(page, "#live-values"), /seed of the simulated device is public/);
  assert.equal(await page.isDisabled("#send-button"), true);
  assert.deepEqual(server.calls, []);
  await page.click("#coins-button");
  await until(page, "#coins-result", `The PCZT spends the coin of ${COIN.value} zatoshis at m/44'/1'/0'/0/0`);
  assert.match(server.addresses, new RegExp(FIRST_ADDRESS));
  const request = JSON.parse(await page.inputValue("#request-params"));
  assert.equal(request.branchId, parseInt(NU8, 16));
  assert.equal(request.expiry, TIP + 120);
  assert.equal(request.inputs[0].prev_hash, Buffer.from(COIN.txid).reverse().toString("hex"));
  assert.equal(request.inputs[0].prev_index, COIN.index);
  assert.equal(request.inputs[0].amount, String(COIN.value));
  assert.deepEqual(request.outputs.map((output) => [output.address ?? output.address_n, output.amount]), [[SECOND_ADDRESS, "100000"], ["m/44'/1'/0'/1/0", String(COIN.value - 110000)]]);
  assert.match(await text(page, "#request-values"), /Fee\s+10000 zatoshis/);

  // A changed request: the app refuses the signature, and it sends nothing.
  await page.check("#change-input");
  await page.click("#confirm-button");
  assert.match(await text(page, "#finish-result"), /The app refuses the signatures/);
  assert.equal(await page.isDisabled("#send-button"), true);

  await page.uncheck("#change-input");
  await page.click("#confirm-button");
  assert.match(await text(page, "#finish-result"), /The transaction is complete. The app can send it/);
  const shown = (await text(page, "#finish-values")).replace(/\s+/g, "");
  assert.deepEqual(server.sent, []);
  await page.click("#send-button");
  await until(page, "#send-result", "The server accepted the transaction");
  assert.equal(server.sent.length, 1);
  assert.ok(shown.includes(server.sent[0]), "the app sent the transaction that the page shows");
  assert.equal(await page.isDisabled("#send-button"), true);
  await page.waitForFunction(() => document.querySelector("#send-result").textContent.includes("is in block"), null, { timeout: 60000 });
  assert.match(await text(page, "#send-result"), new RegExp(`block ${TIP + 1} of Testnet`));
  assert.deepEqual([...new Set(log.external.map((url) => new URL(url).origin))], [new URL(ENDPOINT).origin]);
  assert.deepEqual(log.errors, []);
});

test("a coin on Testnet with the real device: the key first, then the coin of the device", async () => {
  const { page, log } = await open();
  const server = await standInServer(page, SECOND_ADDRESS);
  // The start of the page: no box to select.
  assert.match(await text(page, "#live-values"), /Read the key of the Trezor first/);
  await writeContact(page);
  assert.equal(await page.isDisabled("#coins-button"), true);
  await page.click("#key-button");
  await until(page, "#key-result", "Find the coins of the device now");
  assert.match(await text(page, "#live-values"), new RegExp(FIRST_ADDRESS));
  await page.click("#coins-button");
  await until(page, "#coins-result", "at m/44'/1'/0'/0/1. It pays the address at m/44'/1'/0'/0/2");
  await page.click("#sign-button");
  await until(page, "#finish-result", "The app can send it");
  const sent = log.calls.find(([name]) => name === "signTransaction")[1];
  assert.equal(sent.inputs[0].address_n, "m/44'/1'/0'/0/1");
  await page.click("#send-button");
  await until(page, "#send-result", "The server accepted the transaction");
  assert.equal(server.sent.length, 1);
  assert.deepEqual(log.errors, []);
});

test("no coin on Testnet: the page shows the address for the funds", async () => {
  const { page } = await open();
  await standInServer(page, "tmNotAnAddressOfTheDevice");
  await useSimulator(page);
  await page.click("#coins-button");
  await until(page, "#coins-result", `Send 120000 zatoshis or more of Testnet funds to ${FIRST_ADDRESS}, for example with "Drip TAZ from faucet"`);
  assert.equal(await page.getAttribute("#faucet-link", "href"), "https://faucet.testnet.valargroup.dev");
  assert.equal(await text(page, "#faucet-link"), "Drip TAZ from faucet");
  assert.equal(await page.isDisabled("#send-button"), true);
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
