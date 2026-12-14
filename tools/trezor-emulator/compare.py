"""Compares the results of the emulator with the results of the simulated device.

Usage: compare.py DIRECTORY (with requests.json and one MODEL.json for each model)
"""

import json
import sys
from pathlib import Path

# The Trezor Safe 3 has two revisions with different hardware: T2B1 and T3B1.
MODELS = {
    "T2T1": "Trezor Model T",
    "T2B1": "Trezor Safe 3 (T2B1)",
    "T3B1": "Trezor Safe 3 (T3B1)",
    "T3T1": "Trezor Safe 5",
}
# The models for the requests through Trezor Connect.
CONNECT_MODELS = ["T2T1", "T2B1"]


def squeeze(text):
    return "".join(text.split())


def screen_differences(rows, screens):
    """The differences between the rows of the simulated device and the screens of the firmware."""
    found = []
    texts = [squeeze(screen["title"] + screen["text"]) for screen in screens]
    payments = [row for row in rows if row[0].startswith(("Recipient", "Amount"))]
    lock = [row for row in rows if row[0] == "Locktime"]
    summary = [row for row in rows if row[0] in ("Total amount", "Including fee")]
    lock_screens = [text for text in texts if "ocktime" in text]
    if len(texts) != len(payments) + len(lock_screens) + 1:
        found.append(f"the firmware has {len(texts)} screens, the simulated device has rows for {len(payments) + len(lock) + 1}")
    for (label, value), text in zip(payments, texts):
        if squeeze(value) not in text:
            found.append(f"{label}: {value} is not on the screen of the firmware")
    if len(lock) != len(lock_screens):
        found.append("the lock time is on one of the two screens only")
    for (_, value), text in zip(lock, lock_screens):
        if ("noeffect" in squeeze(value)) != ("noeffect" in text):
            found.append("the two screens show a different effect of the lock time")
        if value.startswith("block height") and value.split()[-1] not in text:
            found.append("the height of the lock time is not on the screen of the firmware")
    for label, value in summary:
        if not texts or squeeze(value) not in texts[-1]:
            found.append(f"{label}: {value} is not on the last screen of the firmware")
    return found


def verdict_of(request, simulated, real, with_screens):
    """The verdict for one request, and if the two results are different."""
    if "signatures" in simulated and "signatures" in real:
        differences = screen_differences(simulated["rows"], real["screens"]) if with_screens else []
        if simulated["signatures"] != real["signatures"] or simulated["serialized_tx"] != real["serialized_tx"]:
            differences.insert(0, "the signatures or the transactions have different bytes")
        same = "same bytes, same screens" if with_screens else "same bytes"
        verdict = same if not differences else "DIFFERENT: " + "; ".join(differences)
    elif "signatures" not in simulated and "signatures" not in real:
        differences = []
        verdict = "the two refuse"
    else:
        side = "the firmware signs" if "signatures" in real else f"the firmware refuses ({real.get('error')})"
        differences = [side]
        verdict = f"DIFFERENT: {side}, the simulated device does the opposite"
    if differences and request.get("known"):
        return "known difference: " + request["known"], False
    return verdict, bool(differences)


def main():
    directory = Path(sys.argv[1])
    requests = json.load(open(directory / "requests.json"))
    failures = 0
    for model, name in MODELS.items():
        results = json.load(open(directory / f"{model}.json"))
        firmware = next(iter(results.values())).get("firmware", "?")
        print(f"\n{name}, firmware {firmware}, through the Python library of Trezor")
        for request in requests:
            verdict, different = verdict_of(request, request["simulated"], results[request["name"]], True)
            failures += different
            print(f"  {request['name']:30} {verdict}")

    # The same requests through Trezor Connect. The driver of that route reads no screens.
    for model in CONNECT_MODELS:
        connect = json.load(open(directory / f"connect-{model}.json"))
        print(f"\n{MODELS[model]}, through Trezor Connect {connect['connect']}")
        expected = json.load(open(directory / f"{model}.json"))
        account = connect["account"]
        print(f"  {'key of the account':30} public key {account.get('publicKey', account.get('error'))}")
        failures += "publicKey" not in account
        for request in requests:
            verdict, different = verdict_of(request, request["simulated"], connect["requests"][request["name"]], False)
            # Trezor Connect must also give the bytes of the Python library, for a request with a known difference.
            python, through = expected[request["name"]], connect["requests"][request["name"]]
            if python.get("signatures") != through.get("signatures") or python.get("serialized_tx") != through.get("serialized_tx"):
                verdict, different = "DIFFERENT: Trezor Connect and the Python library give different results", True
            failures += different
            print(f"  {request['name']:30} {verdict}")

    print(f"\n{failures} differences that are not known." if failures else "\nThe simulated device and the firmware agree.")
    sys.exit(1 if failures else 0)


main()
