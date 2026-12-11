"""Compares the results of the emulator with the results of the simulated device.

Usage: compare.py DIRECTORY (with requests.json and one MODEL.json for each model)
"""

import json
import sys
from pathlib import Path

MODELS = {"T2T1": "Trezor Model T", "T3T1": "Trezor Safe 5"}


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


def main():
    directory = Path(sys.argv[1])
    requests = json.load(open(directory / "requests.json"))
    failures = 0
    for model, name in MODELS.items():
        results = json.load(open(directory / f"{model}.json"))
        firmware = next(iter(results.values())).get("firmware", "?")
        print(f"\n{name} ({model}), firmware {firmware}")
        for request in requests:
            simulated, real = request["simulated"], results[request["name"]]
            if "signatures" in simulated and "signatures" in real:
                differences = screen_differences(simulated["rows"], real["screens"])
                if simulated["signatures"] != real["signatures"] or simulated["serialized_tx"] != real["serialized_tx"]:
                    differences.insert(0, "the signatures or the transactions have different bytes")
                verdict = "same bytes, same screens" if not differences else "DIFFERENT: " + "; ".join(differences)
            elif "signatures" not in simulated and "signatures" not in real:
                differences = []
                verdict = "the two refuse"
            else:
                side = "the firmware signs" if "signatures" in real else f"the firmware refuses ({real.get('error')})"
                differences = [side]
                verdict = f"DIFFERENT: {side}, the simulated device does the opposite"
            if differences and request.get("known"):
                verdict = "known difference: " + request["known"]
            elif differences:
                failures += 1
            print(f"  {request['name']:30} {verdict}")
    print(f"\n{failures} differences that are not known." if failures else "\nThe simulated device and the firmware agree.")
    sys.exit(1 if failures else 0)


main()
