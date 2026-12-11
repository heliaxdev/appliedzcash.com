// Sends each request to the emulator through Trezor Connect for Node.js and writes the results.
// Usage: node connect.mjs REQUESTS.json RESULTS.json (drive_connect.py does this, in the container).
// The transport is UDP to the emulator. The container has no network. Thus, the manifest goes nowhere.
import { readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";

const require = createRequire("/connect/");
const TrezorConnect = require("@trezor/connect").default;
const { version } = require("@trezor/connect/package.json");

const SECONDS = 60;
const ACCOUNT_PATH = "m/44'/1'/0'";
const [requestsFile, resultsFile] = process.argv.slice(2);
const requests = JSON.parse(readFileSync(requestsFile));

const answer = (promise) =>
  Promise.race([
    promise,
    new Promise((_, reject) => setTimeout(() => reject(new Error(`Trezor Connect gave no answer in ${SECONDS} seconds.`)), SECONDS * 1000)),
  ]);

await TrezorConnect.init({
  manifest: { email: "check@example.test", appUrl: "http://localhost", appName: "Check of the simulated Trezor" },
  transports: ["UdpTransport"],
  pendingTransportEvent: true,
  lazyLoad: false,
});

const results = { connect: version, requests: {} };
// The call of the demo page for the key of the account.
const key = await answer(TrezorConnect.getPublicKey({ path: ACCOUNT_PATH, coin: "taz" }));
results.account = key.success ? { publicKey: key.payload.publicKey, chainCode: key.payload.chainCode } : { error: key.payload.error };

for (const request of requests) {
  let result;
  try {
    const signed = await answer(TrezorConnect.signTransaction(structuredClone(request.params)));
    result = signed.success
      ? { signatures: signed.payload.signatures, serialized_tx: signed.payload.serializedTx }
      : { error: `${signed.payload.code}: ${signed.payload.error}` };
  } catch (error) {
    result = { error: String(error.message ?? error) };
  }
  results.requests[request.name] = result;
  console.log(`Trezor Connect ${version} ${request.name}: ${result.signatures ? "signed" : "refused"}`);
}
writeFileSync(resultsFile, JSON.stringify(results, null, 1));
process.exit(0);
