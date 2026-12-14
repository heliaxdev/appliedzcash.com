# What the demo assumes about Trezor

The hardware signing demo has a path for a real Trezor. No person tested that path with a device. This file lists each assumption of the demo about Trezor, and the check for it. A row with no check is not proven.

Last update: 14 December 2026. Firmware 2.13.1. Trezor Connect 9.7.4, the version that `connect.trezor.io/9/` serves.

## The checks

| Name | What it is | Command |
|---|---|---|
| Emulator check | 27 requests to the emulator of the firmware, through the Python library of Trezor and through Trezor Connect for Node.js. It compares each byte with the simulated device | `tools/trezor-emulator/run.sh` |
| Page test | The page in a browser, with a stand-in for Trezor Connect that signs as the firmware does | `tools/trezor-emulator/page.mjs` |
| Rust tests | The tests of the demo crate | `cargo test --locked` in `demo/` |
| Source | The code of `@trezor/connect` 9.7.4 from npm, read on 11 December 2026 | — |

## Firmware

| # | Assumption | Check | Status |
|---|---|---|---|
| F1 | The device signs the signature hash of ZIP 244 with SIGHASH_ALL. The signature is deterministic (RFC 6979), has a low S, and is DER with no sighash byte | Emulator check: the same bytes for each request that the two sign | Holds |
| F2 | The device accepts each branch ID in the request. The sample has the branch ID of NU8 (`0x42E13092`), which is active on Testnet from height 4726000 | Emulator check: the sample, "branch ID of NU5", "branch ID of NU7", "unknown branch ID" | Holds |
| F3 | The device asks for no previous transaction for a version 5 transaction | Emulator check: the coin of each request is not on the chain | Holds |
| F4 | The device hides an output to its own account on chain 0 or 1, with an amount above zero. It shows each other output as a payment | Emulator check: the screens of 8 requests about change | Holds |
| F5 | The device refuses a path with an index above 1000000, or with a chain other than 0 or 1 | Emulator check: 4 requests | Holds |
| F6 | The screens have the recipient, the amount, the lock time, the total amount and the fee, in this order | Emulator check: the values on the screens | Holds |
| F7 | The Trezor Model T, the two revisions of the Trezor Safe 3 (T2B1 and T3B1) and the Trezor Safe 5 give the same results | Emulator check: four models. The Model T and the Safe 3 (T2B1) also through Trezor Connect | Holds |
| F8 | The Trezor Model One and the Trezor Safe 7 give the same results | None. The Model One has a different firmware | Open |
| F9 | Firmware 2.5.1 of the Model T is the first version that signs a version 5 transaction | One run on 11 December 2026: versions 2.5.1 to 2.11.0 give the same bytes for the sample, and versions 2.3.6 to 2.4.3 answer "Unsupported transaction version". The run is not in `run.sh` | Holds for the Model T |
| F11 | Each firmware release of the Trezor Safe 3 signs a version 5 transaction | One run on 11 December 2026 with the first releases: 2.6.3, 2.6.4 and 2.9.0 for T2B1, and 2.8.3, 2.8.7 and 2.11.0 for T3B1. Each gives the same bytes for the sample. The run is not in `run.sh` | Holds |
| F10 | A device behaves as its emulator | None. The emulator is the same firmware code with different drivers | Open: a person with a device |

## Trezor Connect

| # | Assumption | Check | Status |
|---|---|---|---|
| C1 | Trezor Connect sends version, version group ID, branch ID, lock time and expiry to the device with no change | Source: `lib/api/signTransaction.js` maps each field one to one. Emulator check through Trezor Connect: the same bytes for each request | Holds |
| C2 | Trezor Connect sends each input and each output to the device with no change. It adds no sequence number | Source: `lib/api/bitcoin/inputs.js`, `outputs.js`, `signtx.js`. Emulator check through Trezor Connect, with requests for the sequence number, the lock time and two inputs | Holds |
| C3 | The page always sends version, version group ID and branch ID. Trezor Connect puts its own values in the place of an absent one | Rust tests: the request text has the three fields. Page test: the fields of the call | Holds |
| C4 | Trezor Connect accepts the coin `taz`, paths as text and amounts as text | Emulator check through Trezor Connect | Holds |
| C5 | Trezor Connect asks for no previous transaction for `taz` with version 5 | Source: `lib/api/bitcoin/refTx.js`. Emulator check through Trezor Connect, in a container with no network | Holds |
| C6 | After the signing, Trezor Connect reads the transaction again and compares each output. That check accepts a version 5 transaction of `taz` | Source: `lib/api/bitcoin/signtxVerify.js`. Emulator check through Trezor Connect: no error after the signing | Holds |
| C7 | The result has `signatures` and `serializedTx`. An error has `success: false` and the text in `payload.error` | Emulator check through Trezor Connect | Holds |
| C8 | `getPublicKey` with the path `m/44'/1'/0'` and the coin `taz` gives `publicKey` and `chainCode` as hex | Emulator check through Trezor Connect: the key of the account. Rust tests: that key gives the sample PCZT | Holds |
| C9 | Trezor Connect does not send the transaction to the network | Source: `push` is false if the request has no `push`. The page test compares the fields of the call | Holds |
| C10 | The script at `connect.trezor.io/9/trezor-connect.js` has the same behaviour as the npm package of the same version | Partly: a review read the served script. The script loads more code from Trezor in a window, which no check reads | Open |
| C11 | `init` accepts `lazyLoad` and a manifest with `email`, `appUrl` and `appName`, in the browser. The email address is the address that the user writes in the demo | Emulator check through Trezor Connect for Node.js only | Open in the browser |
| C12 | The Trezor window opens after the press of a button | The page loads Trezor Connect before the press. A test browser does not block a window | Open: a person |
| C13 | Trezor Connect keeps one passphrase session between the key call and the signing call | None | Open |
| C14 | The Trezor window can use WebUSB, or the bridge of Trezor Suite on `127.0.0.1` | None. The emulator check uses UDP. Recent Chrome asks the user before a public page may call `127.0.0.1` | Open: a person |
| C15 | `connect.trezor.io/9/` stays in service | Trezor Connect 9.7.4 prints: "Trezor Connect 9 is deprecated and its support ends on December 31, 2026." The guide for version 10 says that version 9 keeps working | Open, see below |

## The app

| # | Assumption | Check | Status |
|---|---|---|---|
| A1 | The signature hash of the app is the hash that Zcash nodes calculate | Rust tests: six test vectors of ZIP 244, and the hash of the Signer of the pczt crate. The transaction of one firmware test is on Testnet at height 1856258 with the bytes that the simulated device makes (txid `c5309bd6a18f6bf374918b1c96e872af02e80d678c53d37547de03048ace79bf`, fetched on 11 December 2026) | Holds |
| A2 | The child keys that the app makes from the key of the account are the keys of the device | Rust tests. The key of the account from the emulator gives the sample PCZT | Holds |

## The Testnet server

The demo can spend a coin of the device on Testnet. It uses the lightwalletd server of the site (`scripts/testnet.js`).

| # | Assumption | Check | Status |
|---|---|---|---|
| S1 | `GetAddressUtxos` gives each coin of the addresses, with the txid in the order of the transaction encoding | Script tests with fixed bytes. One read of the server on 14 December 2026: five coins of the address of the public test seed | Holds |
| S2 | `GetLightdInfo` gives the consensus branch ID and the height of the tip | Script tests. One read on 14 December 2026: `42e13092` (NU8) | Holds |
| S3 | The PCZT of the demo for a coin is the PCZT that the builder and the Updater of the pczt crate make | Rust tests: the same bytes | Holds |
| S4 | Nodes accept a version 5 transaction with the branch ID of NU8 and a fee of 10000 zatoshis (ZIP 317, one input and two outputs) | One send on 14 December 2026, with the simulated device on the page of the site: the transaction `9ebf770902fa62deb8d252760e67237f6ff4d0a04f178420a4fe3a16c31ed36f` is in block 4743954 of Testnet, with the bytes that the page showed | Holds |
| S5 | `SendTransaction` gives the code 0 for a transaction that the node accepted. The text of the answer is the txid in quotes | Script tests with fixed bytes. Page test with a stand-in for the server. The send of S4 | Holds |
| S6 | A block has the transaction in a short time | The send of S4: the block came during the wait of the page, 9 blocks after the tip that the PCZT used. From 11 to 14 December 2026 the tip moved by 104 blocks only. Thus, a block can also take an hour or more. The page waits 15 minutes | Holds on that day |
| S7 | After the block, the server lists the new coins of the device and no longer lists the coin that the transaction spent | One read after the send of S4: the payment of 100000 zatoshis at `m/44'/1'/0'/0/1` and the change of 70870000 zatoshis at `m/44'/1'/0'/1/0` | Holds |

## Trezor Connect 9 and 10

The page loads Trezor Connect 9 from a script address. Version 9 says that its support ends on 31 December 2026. The guide for version 10 says that version 9 keeps working, with no end date.

Version 10 is different in ways that matter for this site:

- It has no script address. The guide gives an npm package only, which needs a bundler. The site has no npm packages.
- It has no Trezor window. The user confirms in Trezor Suite, or in Trezor Suite on the web.
- The server of the page must send headers that allow `suite.trezor.io`.

Thus, a move to version 10 is a new design of the real device path, not a change of one address. No check in this folder uses version 10.

## NU8

Testnet is on NU8 from height 4726000. A version 5 transaction is valid in NU8 (`zcash_primitives` 0.32.0-pre.1, `TxVersion::valid_in_branch`). The demo crate uses `zcash_protocol` 0.11.0, which has no name for NU8. The code of the page needs none: it reads the branch ID of the PCZT as a number. The tests compare with the roles of the pczt crate for the branch of NU7, which those roles know.

## Known differences of the simulated device

- **Keys of two accounts.** The firmware shows a warning and signs. The simulated device refuses the request.
- **Large fee.** The firmware has a warning for a large fee. The simulated device has none.
- **Version 4.** The firmware signs version 4 transactions with their previous transactions. The simulated device signs version 5 only.
