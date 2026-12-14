// Makes the requests of the check and the result of the simulated device for each request.
// Run: node tools/trezor-emulator/requests.mjs > requests.json (run.sh does this).
import { readFileSync } from "node:fs";
import init, * as demo from "../../wasm/demo.js";

await init({ module_or_path: readFileSync(new URL("../../wasm/demo_bg.wasm", import.meta.url)) });

// The request of the sample PCZT of the demo page.
const sample = demo.trezor_sample_pczt();
const bytes = Uint8Array.from(sample.match(/../g).map((byte) => parseInt(byte, 16)));
const base = JSON.parse(demo.trezor_request(bytes).params);

const SECOND_ADDRESS = demo.trezor_sim_changed_address();
const SECOND_COIN = { address_n: "m/44'/1'/0'/0/1", prev_hash: "aa".repeat(32), prev_index: 3, amount: "50000", script_type: "SPENDADDRESS" };
const NO_MAXIMUM_SEQUENCE = 0xfffffffe;

// Each entry: a name, a change to the base request, and optionally a known difference.
const cases = [
  ["sample", () => {}],
  ["changed address", (p) => { p.outputs[0].address = SECOND_ADDRESS; }],
  ["P2SH payment", (p) => { p.outputs[0].address = "t2UNzUUx8mWBCRYPRezvA363EYXyEpHokyi"; }],
  ["two payments", (p) => { p.outputs.splice(1, 0, { address: SECOND_ADDRESS, amount: "10000", script_type: "PAYTOADDRESS" }); p.outputs[2].amount = "29000"; }],
  ["no change", (p) => { p.outputs.pop(); p.outputs[0].amount = "99000"; }],
  ["two inputs", (p) => { p.inputs.push(SECOND_COIN); p.outputs[0].amount = "110000"; }],
  ["large fee", (p) => { p.outputs[1].amount = "1000"; }],
  ["expiry 0", (p) => { p.expiry = 0; }],
  // The sample has the branch ID of NU8 (0x42e13092), the branch of Testnet from height 4,726,000.
  ["branch ID of NU5", (p) => { p.branchId = 0xc2d6d0b4; }],
  ["branch ID of NU7", (p) => { p.branchId = 0x77190ad9; }],
  ["unknown branch ID", (p) => { p.branchId = 0x12345678; }],
  ["lock time, default sequence", (p) => { p.locktime = 500000; }],
  ["lock time as a height", (p) => { p.locktime = 500000; p.inputs[0].sequence = NO_MAXIMUM_SEQUENCE; }],
  ["lock time as a time", (p) => { p.locktime = 1800000000; p.inputs[0].sequence = NO_MAXIMUM_SEQUENCE; }],
  ["change on chain 0", (p) => { p.outputs[1].address_n = "m/44'/1'/0'/0/5"; }],
  ["change at index 1000000", (p) => { p.outputs[1].address_n = "m/44'/1'/0'/1/1000000"; }],
  ["change at index 1000001", (p) => { p.outputs[1].address_n = "m/44'/1'/0'/1/1000001"; }],
  ["change on chain 2", (p) => { p.outputs[1].address_n = "m/44'/1'/0'/2/0"; }],
  ["change with no amount", (p) => { p.outputs[1].amount = "0"; }],
  ["output to account 1", (p) => { p.outputs[1].address_n = "m/44'/1'/1'/1/0"; }],
  ["output to account 21", (p) => { p.outputs[1].address_n = "m/44'/1'/21'/1/0"; }],
  ["input of account 1", (p) => { p.inputs[0].address_n = "m/44'/1'/1'/0/0"; }],
  ["input at index 1000000", (p) => { p.inputs[0].address_n = "m/44'/1'/0'/0/1000000"; }],
  ["input at index 1000001", (p) => { p.inputs[0].address_n = "m/44'/1'/0'/0/1000001"; }],
  ["input on chain 2", (p) => { p.inputs[0].address_n = "m/44'/1'/0'/2/0"; }],
  ["outputs larger than inputs", (p) => { p.outputs[0].amount = "100000"; }],
  [
    "inputs of two accounts",
    (p) => { p.inputs.push({ ...SECOND_COIN, address_n: "m/44'/1'/1'/0/0" }); p.outputs[0].amount = "110000"; },
    "The firmware shows a warning and signs. The simulated device refuses the keys of two accounts.",
  ],
];

const values = (object) => {
  const out = {};
  for (const key of Object.getOwnPropertyNames(Object.getPrototypeOf(object))) {
    if (key !== "constructor" && typeof object[key] !== "function") out[key] = object[key];
  }
  return out;
};

const requests = cases.map(([name, change, known]) => {
  const params = structuredClone(base);
  change(params);
  const text = JSON.stringify(params);
  const simulated = {};
  try {
    const screen = values(demo.trezor_sim_screen(text));
    simulated.rows = screen.labels.map((label, i) => [label, screen.values[i]]);
    Object.assign(simulated, values(demo.trezor_sim_sign(text)));
  } catch (error) {
    simulated.error = String(error.message ?? error);
  }
  return { name, params, simulated, known };
});

console.log(JSON.stringify(requests, null, 1));
