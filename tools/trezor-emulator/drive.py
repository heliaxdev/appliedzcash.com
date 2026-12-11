"""Sends each request to the emulator of the Trezor firmware and writes the results.

Usage: drive.py MODEL REQUESTS.json RESULTS.json

Each request starts a new emulator with the phrase of 12 times "all". The debug link of the
emulator gives the text of each screen. Then it confirms the screen.
"""

import json
import signal
import sys
import tempfile
from pathlib import Path

from trezorlib import btc, debuglink, messages
from trezorlib._internal.emulator import CoreEmulator
from trezorlib.tools import parse_path

PHRASE = " ".join(["all"] * 12)
COINS = {"taz": "Zcash Testnet", "zec": "Zcash"}
SECONDS = 40


def messages_of(params):
    inputs = []
    for item in params["inputs"]:
        fields = {"sequence": item["sequence"]} if "sequence" in item else {}
        inputs.append(
            messages.TxInputType(
                address_n=parse_path(item["address_n"]),
                prev_hash=bytes.fromhex(item["prev_hash"]),
                prev_index=item["prev_index"],
                amount=int(item["amount"]),
                script_type=getattr(messages.InputScriptType, item["script_type"]),
                **fields,
            )
        )
    outputs = []
    for item in params["outputs"]:
        fields = {"address": item["address"]} if "address" in item else {"address_n": parse_path(item["address_n"])}
        outputs.append(
            messages.TxOutputType(
                amount=int(item["amount"]),
                script_type=getattr(messages.OutputScriptType, item["script_type"]),
                **fields,
            )
        )
    details = {
        "version": params["version"],
        "version_group_id": params["versionGroupId"],
        "branch_id": params["branchId"],
        "lock_time": params["locktime"],
        "expiry": params["expiry"],
    }
    return inputs, outputs, details


class NoAnswer(Exception):
    pass


def no_answer(*_):
    raise NoAnswer(f"The emulator gave no answer in {SECONDS} seconds.")


def run(model, params):
    result = {"screens": []}
    emulator = CoreEmulator(Path(f"/emu/emu-{model}"), tempfile.mkdtemp(), headless=True)
    try:
        signal.alarm(SECONDS)
        emulator.start()
        context = emulator.client
        features = context.features
        result["firmware"] = f"{features.major_version}.{features.minor_version}.{features.patch_version}"
        debuglink.load_device_by_mnemonic(
            context.get_seedless_session(), mnemonic=PHRASE, pin=None, passphrase_protection=False, label="check"
        )
        session = context.get_session()

        def confirm_each_screen():
            while True:
                request = yield
                layout = context.debug.read_layout()
                result["screens"].append({"title": layout.title(), "text": layout.text_content()})
                context.debug.press_yes()

        inputs, outputs, details = messages_of(params)
        with context:
            context.set_input_flow(confirm_each_screen)
            signatures, transaction = btc.sign_tx(session, COINS[params["coin"]], inputs, outputs, **details)
        result["signatures"] = [signature.hex() for signature in signatures]
        result["serialized_tx"] = transaction.hex()
    except Exception as error:  # the refusal of the firmware is a result
        result["error"] = f"{type(error).__name__}: {error}"
    finally:
        signal.alarm(0)
        try:
            emulator.stop()
        except Exception:
            pass
    return result


def main():
    model, requests_file, results_file = sys.argv[1:4]
    signal.signal(signal.SIGALRM, no_answer)
    results = {}
    for request in json.load(open(requests_file)):
        results[request["name"]] = run(model, request["params"])
        print(f"{model} {request['name']}: {'signed' if 'signatures' in results[request['name']] else 'refused'}", flush=True)
    json.dump(results, open(results_file, "w"), indent=1)


main()
