// Hardware signing demo: the app makes a request from a PCZT, a Trezor signs the request, and
// the app verifies the signatures against its own PCZT. The Trezor is a simulation in the WASM
// module, or a real device through Trezor Connect.
import { loadDemo } from "./wasm.js";
import { setStatus, showValues } from "./values.js";

const $ = (id) => document.getElementById(id);
const pcztInput = $("pczt-input");
const sampleButton = $("sample-button");
const requestValues = $("request-values");
const changeInput = $("change-input");
const requestParams = $("request-params");
const deviceValues = $("device-values");
const confirmButton = $("confirm-button");
const cancelButton = $("cancel-button");
const deviceResult = $("device-result");
const finishResult = $("finish-result");
const finishValues = $("finish-values");
const status = $("demo-status");
const simulatorInput = $("simulator-input");
const realDevice = $("real-device");
const keyButton = $("key-button");
const keyResult = $("key-result");
const stepDevice = $("step-device");
const simulatorActions = $("simulator-actions");
const realActions = $("real-actions");
const signButton = $("sign-button");

// Trezor Connect is the library of Trezor for web apps. The page loads it only for a real device.
const CONNECT_URL = "https://connect.trezor.io/9/trezor-connect.js";
// Trezor Connect needs a contact address of the app, and it sends the address to Trezor.
// The real device stays off while this address is empty.
const CONNECT_CONTACT = "";
// The Testnet account of the device. The sample PCZT has the keys of this account.
const ACCOUNT_PATH = "m/44'/1'/0'";

let connect = null; // Trezor Connect after a correct start
let connectScript = null; // the load of the script, one time only
function loadConnect() {
  if (connect) return Promise.resolve(connect);
  if (!CONNECT_CONTACT) {
    return Promise.reject(new Error("The demo has no contact address for Trezor Connect. Thus, it cannot use a real device."));
  }
  // A second call after an error must not add the script again.
  connectScript ??= new Promise((resolve, reject) => {
    const script = document.createElement("script");
    script.src = CONNECT_URL;
    script.onload = resolve;
    script.onerror = () => {
      script.remove();
      connectScript = null;
      reject(new Error("The browser cannot load Trezor Connect."));
    };
    document.head.append(script);
  });
  return connectScript.then(async () => {
    const library = window.TrezorConnect;
    if (!connect) {
      await library.init({ lazyLoad: true, manifest: { email: CONNECT_CONTACT, appUrl: location.origin, appName: "Applied Zcash demo" } });
      connect = library;
    }
    return connect;
  });
}

// The payload of a call of Trezor Connect. A call with no success is an error.
async function connectCall(name, params) {
  const library = await loadConnect();
  const result = await library[name](params);
  if (!result.success) throw new Error(result.payload?.error ?? "Trezor Connect gave no result.");
  return result.payload;
}

// The bytes of the hex text in the box. Space between the hex digits is not an error.
function pcztBytes() {
  const hex = pcztInput.value.replace(/\s+/g, "");
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) throw new Error("The PCZT is not valid hex.");
  return Uint8Array.from(hex.match(/../g) ?? [], (byte) => parseInt(byte, 16));
}

const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;

function showResult(el, text, state) {
  el.className = state ? `result ${state}` : "result";
  el.textContent = text;
}

try {
  const demo = await loadDemo();
  const changedAddress = demo.trezor_sim_changed_address();
  let bytes = null; // the PCZT of the app
  let deviceParams = null; // the request that the device receives
  let account = null; // the public key and the chain code of the account of the real device

  const simulated = () => simulatorInput.checked;
  const samplePczt = () => (!simulated() && account ? demo.trezor_sample_pczt_for_account(account.publicKey, account.chainCode) : demo.trezor_sample_pczt());

  const clearDevice = () => {
    deviceValues.replaceChildren();
    confirmButton.disabled = cancelButton.disabled = signButton.disabled = true;
    showResult(deviceResult, "");
    showResult(finishResult, "");
    finishValues.replaceChildren();
  };

  // Step 1: the request of the app. Then the screen of the device for the request that it receives.
  const update = () => {
    clearDevice();
    deviceParams = null;
    let request;
    try {
      bytes = pcztBytes();
      request = demo.trezor_request(bytes);
      setStatus(status);
    } catch (error) {
      bytes = null;
      requestValues.replaceChildren();
      requestParams.value = "";
      setStatus(status, error.message);
      return;
    }
    // The numbers of the inputs and the outputs start at 0, as in the messages of the demo crate.
    const rows = [["Coin", request.coin]];
    request.input_paths.forEach((path, i) => {
      rows.push([`Input ${i}`, `${request.input_amounts[i]} zatoshis, key at ${path}, coin ${request.input_coins[i]}`]);
    });
    request.output_kinds.forEach((kind, i) => {
      const target = kind === "change" ? `change to the key at ${request.output_targets[i]}` : `payment to ${request.output_targets[i]}`;
      rows.push([`Output ${i}`, `${request.output_amounts[i]} zatoshis, ${target}`]);
    });
    rows.push(["Fee", `${request.fee} zatoshis`]);
    showValues(requestValues, rows);

    deviceParams = request.params;
    if (changeInput.checked) {
      const payment = request.output_kinds.indexOf("payment");
      if (payment < 0) {
        showResult(deviceResult, "The request has no payment address. Thus, the demo changed nothing.");
      } else {
        deviceParams = deviceParams.replace(`"address": "${request.output_targets[payment]}"`, `"address": "${changedAddress}"`);
      }
    }
    requestParams.value = deviceParams;

    // The real device shows the request on its own screen. The sample PCZT must have the keys
    // of the device first. With the keys of the simulated device, the app refuses each signature.
    if (!simulated()) {
      signButton.disabled = !account;
      if (!account) showResult(deviceResult, "Read the key of the Trezor first.");
      return;
    }
    try {
      const screen = demo.trezor_sim_screen(deviceParams);
      showValues(deviceValues, screen.labels.map((label, i) => [label, screen.values[i]]));
      confirmButton.disabled = cancelButton.disabled = false;
    } catch (error) {
      deviceParams = null;
      showResult(deviceResult, `The device refuses the request. ${error.message}`, "mismatch");
    }
  };

  // Step 3: the app verifies the signatures of the device against its PCZT.
  const verify = (signatures, serializedTx) => {
    showResult(deviceResult, `The user confirmed. The device gave ${plural(signatures.length, "signature", "signatures")}.`);
    const rows = signatures.map((signature, i) => [`Signature of input ${i}`, signature]);
    try {
      const finished = demo.finish_with_trezor_signatures(bytes, signatures);
      const same = finished.tx === serializedTx;
      showResult(finishResult, `Each signature is correct for the PCZT of the app. The transaction is complete. The demo does not send it.`, "match");
      rows.push(["Transaction, hex", finished.tx], ["txid as explorers show it", finished.txid]);
      rows.push(["Transaction of the device", same ? "The same bytes as the transaction of the app." : "Different bytes from the transaction of the app."]);
    } catch (error) {
      showResult(finishResult, `The app refuses the signatures. ${error.message}`, "mismatch");
    }
    showValues(finishValues, rows);
  };

  // Step 2 with the simulated device: the device signs after the user confirms.
  confirmButton.addEventListener("click", () => {
    if (!bytes || !deviceParams) return;
    confirmButton.disabled = cancelButton.disabled = true;
    let signed;
    try {
      signed = demo.trezor_sim_sign(deviceParams);
    } catch (error) {
      showResult(deviceResult, `The device refuses the request. ${error.message}`, "mismatch");
      return;
    }
    verify(signed.signatures, signed.serialized_tx);
  });

  // Step 2 with a real device: Trezor Connect sends the request, and the user confirms on the device.
  signButton.addEventListener("click", async () => {
    if (!bytes || !deviceParams) return;
    signButton.disabled = true;
    showResult(deviceResult, "Confirm the transaction on the Trezor.");
    showResult(finishResult, "");
    finishValues.replaceChildren();
    try {
      const signed = await connectCall("signTransaction", JSON.parse(deviceParams));
      verify(signed.signatures, signed.serializedTx);
    } catch (error) {
      showResult(deviceResult, `The device gave no signature. The answer of Trezor Connect is: ${error.message}`);
    }
    signButton.disabled = !account;
  });

  // The real device gives the public key of its account. The sample PCZT then has its keys.
  keyButton.addEventListener("click", async () => {
    keyButton.disabled = true;
    showResult(keyResult, "Trezor Connect opens a window. Allow the page to read the public key.");
    try {
      const key = await connectCall("getPublicKey", { path: ACCOUNT_PATH, coin: "taz" });
      account = { publicKey: key.publicKey, chainCode: key.chainCode };
      pcztInput.value = samplePczt();
      showResult(keyResult, `The sample PCZT now has the keys of the account ${ACCOUNT_PATH} of the device.`, "match");
      update();
    } catch (error) {
      showResult(keyResult, `The page has no key of the device. ${error.message}`, "mismatch");
    }
    keyButton.disabled = false;
  });

  simulatorInput.addEventListener("change", () => {
    realDevice.hidden = realActions.hidden = simulated();
    simulatorActions.hidden = deviceValues.hidden = !simulated();
    stepDevice.textContent = simulated() ? "2. The simulated device shows the request" : "2. The Trezor shows the request";
    // The page loads Trezor Connect now. Then the browser sees the press of a button as the cause
    // of the Trezor window, and does not block the window.
    if (!simulated()) {
      loadConnect().then(
        () => showResult(keyResult, ""),
        (error) => showResult(keyResult, `The page cannot use a real device. ${error.message}`, "mismatch"),
      );
    }
    pcztInput.value = samplePczt();
    update();
  });

  cancelButton.addEventListener("click", () => {
    confirmButton.disabled = cancelButton.disabled = true;
    showResult(deviceResult, "The user did not confirm. The device gave no signature.");
    showResult(finishResult, "");
    finishValues.replaceChildren();
  });

  sampleButton.addEventListener("click", () => {
    pcztInput.value = samplePczt();
    update();
  });
  pcztInput.addEventListener("input", update);
  changeInput.addEventListener("change", update);

  pcztInput.value = demo.trezor_sample_pczt();
  pcztInput.disabled = sampleButton.disabled = changeInput.disabled = simulatorInput.disabled = false;
  update();
} catch (error) {
  setStatus(status, `the browser cannot load the WASM module (${error.message}).`);
}
