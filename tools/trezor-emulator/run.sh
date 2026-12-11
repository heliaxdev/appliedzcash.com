#!/bin/sh
# Compares the simulated Trezor of the demo with the emulator of the Trezor firmware.
# Needs Docker, Node.js and Python 3, and the demos as WASM in wasm/ (see README.md).
set -eu
cd "$(dirname "$0")"

if [ ! -f ../../wasm/demo_bg.wasm ]; then
  echo "Build the demos to WASM first. The commands are in README.md at the repository root."
  exit 1
fi

out=$(mktemp -d)
node requests.mjs > "$out/requests.json"
docker build --quiet --tag appliedzcash-trezor-emulator . > /dev/null
for model in T2T1 T3T1; do
  docker run --rm -e SDL_VIDEODRIVER=dummy -v "$PWD":/check:ro -v "$out":/out appliedzcash-trezor-emulator \
    python /check/drive.py "$model" /out/requests.json "/out/$model.json" 2> "$out/$model.log"
done
python3 compare.py "$out"
