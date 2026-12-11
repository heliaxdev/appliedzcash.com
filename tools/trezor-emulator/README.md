# Check of the simulated Trezor against the Trezor firmware

The demo of the hardware signing page has a simulated Trezor (`demo/src/trezor_sim.rs`). This check sends the same requests to the simulated device and to the emulator of the Trezor firmware. Then it compares the results.

The emulator is the firmware of a device as a Linux program. Trezor publishes one for each firmware release. The check uses the emulators of the Trezor Model T and the Trezor Safe 5, in a Docker container.

## Usage

Build the demos to WASM (see `README.md` at the repository root). Then run:

```bash
tools/trezor-emulator/run.sh
```

The check needs Docker, Node.js and Python 3. The first run downloads the emulators (about 60 MB) and the Python library of Trezor. The CI of the site does not run this check.

## What the check compares

The simulated device and the emulator have the same seed: the phrase of 12 times the word "all". Trezor signatures are deterministic. Thus, the two must give the same bytes for the same request.

For each request in `requests.mjs`, the check compares:

- the decision: the two sign, or the two refuse;
- each byte of each signature and of the transaction;
- the screens: each recipient, each amount, the lock time, the total amount and the fee.

The words of the screens are different between the two models. Thus, the check compares the values on the screens only.

## Known differences

- **Keys of two accounts.** The firmware shows a warning and signs. The simulated device refuses the request.
- **Large fee.** The firmware has a warning for a large fee. The simulated device has none. No request of the check has such a fee.

## Limits

- The check uses the Python library of Trezor. A web app uses Trezor Connect. The check does not show how Trezor Connect reads the request.
- The check does not use a device. It does not test USB or the permissions of the browser.
- The firmware version is in `Dockerfile`. Change `FIRMWARE` there to check a different release.
