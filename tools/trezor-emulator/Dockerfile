# The emulator of the Trezor firmware and the Python library of Trezor, for run.sh.
# The emulator is the firmware of a device as a Linux program. Trezor publishes one for each release.
FROM python:3.12-slim-trixie

ARG FIRMWARE=2.13.1
ARG TREZORLIB=0.20.2
# The version of Trezor Connect that connect.trezor.io/9/ serves.
ARG CONNECT=9.7.4

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl libsdl3-0 libsdl3-image0 libusb-1.0-0 nodejs npm patchelf \
    && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir "trezor==$TREZORLIB"
# Trezor Connect for Node.js, for the requests through Connect. It is in the image only, not in the site.
RUN mkdir /connect && cd /connect && npm init -y > /dev/null && npm install --ignore-scripts --no-audit --no-fund "@trezor/connect@$CONNECT"

WORKDIR /emu
# The published programs have the loader path of the Nix store. patchelf puts the loader of Debian there.
RUN case "$(uname -m)" in \
      aarch64) suffix="-arm"; loader=/lib/ld-linux-aarch64.so.1 ;; \
      x86_64) suffix=""; loader=/lib64/ld-linux-x86-64.so.2 ;; \
      *) echo "No emulator for $(uname -m)"; exit 1 ;; \
    esac \
    && for model in T2T1 T2B1 T3B1 T3T1; do \
      curl -fsS -o "emu-$model" "https://data.trezor.io/dev/firmware/releases/emulators-new/$model/trezor-emu-core-$model-v$FIRMWARE$suffix" \
      && patchelf --set-interpreter "$loader" "emu-$model" \
      && chmod +x "emu-$model"; \
    done
