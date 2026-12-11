// Hardware signing demo: the app makes a request from a PCZT, a simulated Trezor signs the
// request, and the app verifies the signatures against its own PCZT.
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

  const clearDevice = () => {
    deviceValues.replaceChildren();
    confirmButton.disabled = cancelButton.disabled = true;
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

    try {
      const screen = demo.trezor_sim_screen(deviceParams);
      showValues(deviceValues, screen.labels.map((label, i) => [label, screen.values[i]]));
      confirmButton.disabled = cancelButton.disabled = false;
    } catch (error) {
      deviceParams = null;
      showResult(deviceResult, `The device refuses the request. ${error.message}`, "mismatch");
    }
  };

  // Step 2 and step 3: the device signs, and the app verifies the signatures against its PCZT.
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
    showResult(deviceResult, `The user confirmed. The device gave ${plural(signed.signatures.length, "signature", "signatures")}.`);
    const rows = signed.signatures.map((signature, i) => [`Signature of input ${i}`, signature]);
    try {
      const finished = demo.finish_with_trezor_signatures(bytes, signed.signatures);
      const same = finished.tx === signed.serialized_tx;
      showResult(finishResult, `Each signature is correct for the PCZT of the app. The transaction is complete. The demo does not send it.`, "match");
      rows.push(["Transaction, hex", finished.tx], ["txid as explorers show it", finished.txid]);
      rows.push(["Transaction of the device", same ? "The same bytes as the transaction of the app." : "Different bytes from the transaction of the app."]);
    } catch (error) {
      showResult(finishResult, `The app refuses the signatures. ${error.message}`, "mismatch");
    }
    showValues(finishValues, rows);
  });

  cancelButton.addEventListener("click", () => {
    confirmButton.disabled = cancelButton.disabled = true;
    showResult(deviceResult, "The user did not confirm. The device gave no signature.");
    showResult(finishResult, "");
    finishValues.replaceChildren();
  });

  sampleButton.addEventListener("click", () => {
    pcztInput.value = demo.trezor_sample_pczt();
    update();
  });
  pcztInput.addEventListener("input", update);
  changeInput.addEventListener("change", update);

  pcztInput.value = demo.trezor_sample_pczt();
  pcztInput.disabled = sampleButton.disabled = changeInput.disabled = false;
  update();
} catch (error) {
  setStatus(status, `the browser cannot load the WASM module (${error.message}).`);
}
