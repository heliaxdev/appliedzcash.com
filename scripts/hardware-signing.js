// Hardware signing demo: the app makes a request from a PCZT, a Trezor signs the request, and
// the app verifies the signatures against its own PCZT. The Trezor is a simulation in the WASM
// module, or a real device through Trezor Connect. The PCZT is a sample with a coin that is not
// on the chain, or a PCZT for a coin of the device on Testnet. The app sends the second one.
import { loadDemo } from "./wasm.js";
import { setStatus, showValues } from "./values.js";
import { addressUtxos, sendTransaction, serverInfo, transaction } from "./testnet.js";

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
const contactInput = $("contact-input");
const keyButton = $("key-button");
const keyResult = $("key-result");
const stepDevice = $("step-device");
const simulatorActions = $("simulator-actions");
const realActions = $("real-actions");
const signButton = $("sign-button");
const liveInput = $("live-input");
const liveCoin = $("live-coin");
const liveValues = $("live-values");
const coinsButton = $("coins-button");
const coinsResult = $("coins-result");
const sendStep = $("send-step");
const sendButton = $("send-button");
const sendResult = $("send-result");
const sendValues = $("send-values");

// Trezor Connect is the library of Trezor for web apps. The page loads it only for a real device.
const CONNECT_URL = "https://connect.trezor.io/9/trezor-connect.js";
// The Testnet account of the device. Each PCZT of the demo has the keys of this account.
const ACCOUNT_PATH = "m/44'/1'/0'";
// The app looks for coins at the first addresses of chain 0 and of chain 1 of the account.
const ADDRESSES = 5;
// The smallest coin for a Testnet PCZT, in zatoshis: the payment, the fee and the smallest change.
const SMALLEST_COIN = 120000n;
// The number of blocks from the tip of the chain to the expiry height of a Testnet PCZT.
const EXPIRY_BLOCKS = 120;
// The app asks the server for the block of the transaction at this interval, this number of times.
const WAIT_SECONDS = 20;
const WAIT_TIMES = 45;

// Trezor Connect needs a contact address of the app, and it gives the address to Trezor. This
// site has no such address. Thus, the user of a real device gives one.
const contact = () => contactInput.value.trim();

let connect = null; // Trezor Connect after a correct start
let connectScript = null; // the load of the script, one time only
function loadConnect() {
  if (connect) return Promise.resolve(connect);
  if (!/^\S+@\S+\.\S+$/.test(contact())) {
    return Promise.reject(new Error("Trezor Connect needs a contact address. Write your email address in the field first."));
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
      await library.init({ lazyLoad: true, manifest: { email: contact(), appUrl: location.origin, appName: "Applied Zcash demo" } });
      connect = library;
      // Trezor Connect has the address now. A different address needs a new load of the page.
      contactInput.readOnly = true;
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

const hexBytes = (hex) => Uint8Array.from(hex.match(/../g) ?? [], (byte) => parseInt(byte, 16));
const bytesHex = (bytes) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");

// The bytes of the hex text in the box. Space between the hex digits is not an error.
function pcztBytes() {
  const hex = pcztInput.value.replace(/\s+/g, "");
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) throw new Error("The PCZT is not valid hex.");
  return hexBytes(hex);
}

const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;

function showResult(el, text, state) {
  el.className = state ? `result ${state}` : "result";
  el.textContent = text;
}

const pause = (seconds) => new Promise((resolve) => setTimeout(resolve, seconds * 1000));

try {
  const demo = await loadDemo();
  const simulatedAccount = (() => {
    const account = demo.trezor_sim_account();
    return { publicKey: account.public_key, chainCode: account.chain_code };
  })();
  // The addresses for a changed request. The second one is for a request that pays the first one.
  const changedAddresses = [demo.trezor_sim_changed_address(), demo.trezor_account_addresses(simulatedAccount.publicKey, simulatedAccount.chainCode, 3)[2]];
  let bytes = null; // the PCZT of the app
  let deviceParams = null; // the request that the device receives
  let realAccount = null; // the public key and the chain code of the account of the real device
  let livePczt = null; // the PCZT for a coin on Testnet, as hex
  let finishedTx = null; // the transaction that the app made from the PCZT, as hex
  let finishedTxid = null;
  let waits = 0; // a new number stops an older wait for a block

  const simulated = () => simulatorInput.checked;
  const live = () => liveInput.checked;
  // The key of the account of the device in use. A real device gives it after a press of a button.
  const account = () => (simulated() ? simulatedAccount : realAccount);
  // The PCZT for the box: the PCZT for the coin on Testnet, or the sample. With "Use a coin on
  // Testnet", the box is empty until the app has a coin.
  const samplePczt = () => {
    if (live()) return livePczt ?? "";
    return !simulated() && realAccount ? demo.trezor_sample_pczt_for_account(realAccount.publicKey, realAccount.chainCode) : demo.trezor_sample_pczt();
  };

  const clearSend = () => {
    waits += 1;
    finishedTx = finishedTxid = null;
    sendButton.disabled = true;
    showResult(sendResult, "");
    sendValues.replaceChildren();
  };

  const clearDevice = () => {
    deviceValues.replaceChildren();
    confirmButton.disabled = cancelButton.disabled = signButton.disabled = true;
    showResult(deviceResult, "");
    showResult(finishResult, "");
    finishValues.replaceChildren();
    clearSend();
  };

  // Step 1: the request of the app. Then the screen of the device for the request that it receives.
  const update = () => {
    clearDevice();
    deviceParams = null;
    let request;
    // An empty box is the state before the app has a coin. It is not an error.
    if (pcztInput.value.trim() === "") {
      bytes = null;
      requestValues.replaceChildren();
      requestParams.value = "";
      setStatus(status);
      return;
    }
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
        const paid = request.output_targets[payment];
        const changedAddress = changedAddresses.find((address) => address !== paid);
        deviceParams = deviceParams.replace(`"address": "${paid}"`, `"address": "${changedAddress}"`);
      }
    }
    requestParams.value = deviceParams;

    // The real device shows the request on its own screen. The PCZT must have the keys of the
    // device first. With the keys of the simulated device, the app refuses each signature.
    if (!simulated()) {
      signButton.disabled = !realAccount;
      if (!realAccount) showResult(deviceResult, "Read the key of the Trezor first.");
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
    // The app sends the transaction of the PCZT for the coin on Testnet only, and only with correct signatures.
    const forTestnet = live() && livePczt !== null && pcztInput.value === livePczt;
    try {
      const finished = demo.finish_with_trezor_signatures(bytes, signatures);
      const same = finished.tx === serializedTx;
      const next = forTestnet ? "The app can send it." : "The demo does not send it.";
      showResult(finishResult, `Each signature is correct for the PCZT of the app. The transaction is complete. ${next}`, "match");
      rows.push(["Transaction, hex", finished.tx], ["txid as explorers show it", finished.txid]);
      rows.push(["Transaction of the device", same ? "The same bytes as the transaction of the app." : "Different bytes from the transaction of the app."]);
      if (forTestnet) {
        finishedTx = finished.tx;
        finishedTxid = finished.txid;
        sendButton.disabled = false;
      }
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

  cancelButton.addEventListener("click", () => {
    confirmButton.disabled = cancelButton.disabled = true;
    showResult(deviceResult, "The user did not confirm. The device gave no signature.");
    showResult(finishResult, "");
    finishValues.replaceChildren();
    clearSend();
  });

  // Step 2 with a real device: Trezor Connect sends the request, and the user confirms on the device.
  signButton.addEventListener("click", async () => {
    if (!bytes || !deviceParams) return;
    signButton.disabled = true;
    showResult(deviceResult, "Confirm the transaction on the Trezor.");
    showResult(finishResult, "");
    finishValues.replaceChildren();
    clearSend();
    try {
      const signed = await connectCall("signTransaction", JSON.parse(deviceParams));
      verify(signed.signatures, signed.serializedTx);
    } catch (error) {
      showResult(deviceResult, `The device gave no signature. The answer of Trezor Connect is: ${error.message}`);
    }
    signButton.disabled = !realAccount;
  });

  // The real device gives the public key of its account. The PCZTs of the demo then have its keys.
  keyButton.addEventListener("click", async () => {
    keyButton.disabled = true;
    showResult(keyResult, "Trezor Connect opens a window. Allow the page to read the public key.");
    try {
      const key = await connectCall("getPublicKey", { path: ACCOUNT_PATH, coin: "taz" });
      realAccount = { publicKey: key.publicKey, chainCode: key.chainCode };
      livePczt = null;
      const next = live() ? "Find the coins of the device now." : "The sample PCZT now has its keys.";
      showResult(keyResult, `The page has the key of the account ${ACCOUNT_PATH} of the device. ${next}`, "match");
      showLive();
      pcztInput.value = samplePczt();
      update();
    } catch (error) {
      showResult(keyResult, `The page has no key of the device. ${error.message}`, "mismatch");
    }
    keyButton.disabled = false;
  });

  // The page loads Trezor Connect before a press of a button. Then the browser sees the press as
  // the cause of the Trezor window, and does not block the window.
  const preloadConnect = () => {
    if (simulated()) return;
    loadConnect().then(
      () => showResult(keyResult, ""),
      (error) => showResult(keyResult, `The page cannot use a real device. ${error.message}`, "mismatch"),
    );
  };
  contactInput.addEventListener("change", preloadConnect);

  // The addresses of the device, for the user who sends Testnet funds to the first one.
  const addresses = () => {
    const key = account();
    return key ? Array.from(demo.trezor_account_addresses(key.publicKey, key.chainCode, ADDRESSES)) : null;
  };
  const showLive = () => {
    showResult(coinsResult, "");
    const list = live() ? addresses() : null;
    coinsButton.disabled = !list;
    if (!live()) return;
    if (!list) {
      showValues(liveValues, [["Address of the device", "Read the key of the Trezor first."]]);
      return;
    }
    const rows = [["Address of the device", list[0]]];
    if (simulated()) rows.push(["Warning", "The seed of the simulated device is public. Each person can spend the coins at its addresses."]);
    showValues(liveValues, rows);
  };

  // The app finds a coin of the device on Testnet and makes the PCZT that spends it.
  coinsButton.addEventListener("click", async () => {
    const key = account();
    const list = addresses();
    if (!key || !list) return;
    coinsButton.disabled = true;
    showResult(coinsResult, "The page asks the Testnet server for the coins.");
    try {
      const [info, coins] = await Promise.all([serverInfo(), addressUtxos(list)]);
      const usable = coins.filter((coin) => coin.value >= SMALLEST_COIN && list.includes(coin.address));
      if (usable.length === 0) {
        const found = coins.length === 0 ? "The server has no coin" : `The server has ${plural(coins.length, "coin", "coins")}, each too small,`;
        showResult(coinsResult, `${found} for the first addresses of the device. Send ${SMALLEST_COIN} zatoshis or more of Testnet funds to ${list[0]}, for example with "Drip TAZ from faucet". Wait for a block. Then press the button again.`);
        return;
      }
      // The largest coin. The payment goes to the next address of chain 0.
      const coin = usable.reduce((a, b) => (b.value > a.value ? b : a));
      const place = list.indexOf(coin.address);
      const [chain, index] = [place < ADDRESSES ? 0 : 1, place % ADDRESSES];
      const payIndex = chain === 0 ? (index + 1) % ADDRESSES : 0;
      // The txid of the server is in the order of the transaction encoding. The display form has the reverse order.
      const txid = bytesHex(Uint8Array.from(coin.txid).reverse());
      livePczt = demo.trezor_payment_pczt(key.publicKey, key.chainCode, chain, index, txid, coin.index, coin.value.toString(), payIndex, info.branchId, info.height + EXPIRY_BLOCKS);
      showResult(coinsResult, `The PCZT spends the coin of ${coin.value} zatoshis at ${ACCOUNT_PATH}/${chain}/${index}. It pays the address at ${ACCOUNT_PATH}/0/${payIndex} of the same device. The tip of Testnet is block ${info.height}.`, "match");
      pcztInput.value = livePczt;
      update();
    } catch (error) {
      showResult(coinsResult, `The page has no coin. ${error.message}`, "mismatch");
    } finally {
      coinsButton.disabled = false;
    }
  });

  // Step 4: the app sends the transaction. Then it asks the server for the block of the transaction.
  sendButton.addEventListener("click", async () => {
    if (!finishedTx || !finishedTxid) return;
    const [tx, txid] = [finishedTx, finishedTxid];
    sendButton.disabled = true;
    const wait = (waits += 1);
    showResult(sendResult, "The app sends the transaction to the Testnet server.");
    try {
      const answer = await sendTransaction(hexBytes(tx));
      showValues(sendValues, [["txid as explorers show it", txid], ["Answer of the server", answer || "No text."]]);
    } catch (error) {
      showResult(sendResult, `The transaction is not on the network. ${error.message}`, "mismatch");
      return;
    }
    showResult(sendResult, "The server accepted the transaction. The app waits for a block.");
    // The server takes the txid in the order of the transaction encoding.
    const id = hexBytes(txid).reverse();
    for (let n = 0; n < WAIT_TIMES && wait === waits; n += 1) {
      await pause(WAIT_SECONDS);
      if (wait !== waits) return;
      try {
        const found = await transaction(id);
        if (found.chain === "main" && found.height > 0) {
          showResult(sendResult, `The transaction is in block ${found.height} of Testnet. The funds are at the new addresses of the device.`, "match");
          return;
        }
      } catch {
        // The server does not have the transaction yet. The next call asks again.
      }
    }
    if (wait === waits) {
      showResult(sendResult, `The server accepted the transaction. No block has it after ${Math.round((WAIT_SECONDS * WAIT_TIMES) / 60)} minutes. Look for the txid in a Testnet explorer later.`);
    }
  });

  const showMode = () => {
    realDevice.hidden = realActions.hidden = simulated();
    simulatorActions.hidden = deviceValues.hidden = !simulated();
    liveCoin.hidden = sendStep.hidden = !live();
    stepDevice.textContent = simulated() ? "2. The simulated device shows the request" : "2. The Trezor shows the request";
    sampleButton.hidden = live();
    showLive();
  };

  simulatorInput.addEventListener("change", () => {
    livePczt = null;
    showMode();
    pcztInput.value = samplePczt();
    update();
    preloadConnect();
  });

  liveInput.addEventListener("change", () => {
    livePczt = null;
    showMode();
    pcztInput.value = samplePczt();
    update();
  });

  sampleButton.addEventListener("click", () => {
    pcztInput.value = samplePczt();
    update();
  });
  pcztInput.addEventListener("input", update);
  changeInput.addEventListener("change", update);

  pcztInput.value = samplePczt();
  pcztInput.disabled = sampleButton.disabled = changeInput.disabled = simulatorInput.disabled = liveInput.disabled = false;
  showMode();
  update();
} catch (error) {
  setStatus(status, `the browser cannot load the WASM module (${error.message}).`);
}
