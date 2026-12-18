# Check of the simulated Trezor against the Trezor firmware

The demo of the hardware signing page has a simulated Trezor (`demo/src/trezor_sim.rs`). This check sends the same requests to the simulated device and to the emulator of the Trezor firmware. Then it compares the results.

The emulator is the firmware of a device as a Linux program. Trezor publishes one for each firmware release. The check uses the emulators of the Trezor Model T, the Trezor Safe 3 and the Trezor Safe 5, in a Docker container. The Trezor Safe 3 has two revisions with different hardware, T2B1 and T3B1. The check has the two.

The requests go to the emulator two ways: through the Python library of Trezor for each model, and through Trezor Connect for Node.js for the Model T and the Safe 3 (T2B1). A web app uses Trezor Connect. Thus, the second way shows that Trezor Connect sends the request of the demo to the device with no change.

`ASSUMPTIONS.md` lists each assumption of the demo about Trezor, with its check.

## Usage

Build the demos to WASM (see `README.md` at the repository root). Then run:

```bash
tools/trezor-emulator/run.sh
```

The check needs Docker, Node.js and Python 3. The first run downloads the emulators (about 90 MB), the Python library of Trezor and Trezor Connect into the Docker image. Then the container runs with no network. The CI of the site does not run this check.

## The page test

`page.mjs` tests the page in a browser: the simulated device, the real device path with a stand-in for Trezor Connect, and a coin on Testnet with a stand-in for the Testnet server. No test sends a transaction to the network. It needs Playwright, which is not a part of this repository. Start a local server at the repository root. Then run the test from a folder that has Playwright:

```bash
node /path/to/tools/trezor-emulator/page.mjs http://127.0.0.1:8080
```

## What the check compares

The simulated device and the emulator have the same seed: the phrase of 12 times the word "all". Trezor signatures are deterministic. Thus, the two must give the same bytes for the same request.

For each request in `requests.mjs`, the check compares:

- the decision: the two sign, or the two refuse;
- each byte of each signature and of the transaction;
- the screens: each recipient, each amount, the lock time, the total amount and the fee. The way through Trezor Connect reads no screens.

The words of the screens are different between the models. Thus, the check compares the values on the screens only.

## Known differences

- **Keys of two accounts.** The firmware shows a warning and signs. The simulated device refuses the request.
- **Large fee.** The firmware has a warning for a large fee. The simulated device has none. No request of the check has such a fee.

## Limits

- The check uses Trezor Connect for Node.js. The page loads Trezor Connect as a script, which opens a window of Trezor. The check does not use that window.
- The check does not use a device. It does not test USB or the permissions of the browser.
- The versions of the firmware and of Trezor Connect are in `Dockerfile`. Change `FIRMWARE` or `CONNECT` there to check a different release.
- The check has no Trezor Model One and no Trezor Safe 7.
