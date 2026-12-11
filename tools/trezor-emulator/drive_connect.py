"""Starts the emulator and sends each request to it through Trezor Connect for Node.js.

Usage: drive_connect.py MODEL REQUESTS.json RESULTS.json

One emulator with the phrase of 12 times "all" receives all requests. A thread confirms each
screen through the debug link, while connect.mjs sends the requests.
"""

import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from trezorlib import debuglink
from trezorlib._internal.emulator import CoreEmulator

PHRASE = " ".join(["all"] * 12)
IDLE = ("Homescreen", "Lockscreen")


def main():
    model, requests_file, results_file = sys.argv[1:4]
    emulator = CoreEmulator(Path(f"/emu/emu-{model}"), tempfile.mkdtemp(), headless=True)
    emulator.start()
    context = emulator.client
    debuglink.load_device_by_mnemonic(
        context.get_seedless_session(), mnemonic=PHRASE, pin=None, passphrase_protection=False, label="check"
    )
    debug = context.debug
    # Trezor Connect uses the port of the emulator from here.
    emulator.transport.close()

    done = threading.Event()

    def confirm_each_screen():
        while not done.is_set():
            try:
                if debug.read_layout(wait=False).main_component() not in IDLE:
                    debug.press_yes()
            except Exception:
                pass
            time.sleep(0.15)

    thread = threading.Thread(target=confirm_each_screen, daemon=True)
    thread.start()
    code = subprocess.call(["node", str(Path(__file__).with_name("connect.mjs")), requests_file, results_file])
    done.set()
    thread.join()
    emulator.stop()
    sys.exit(code)


main()
