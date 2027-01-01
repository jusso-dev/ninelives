#!/usr/bin/env python3
"""Checks an exported audit ledger without NineLives.

usage: verify-ledger.py FILE [NUMBER HASH]

FILE is audit.jsonl, a CEF export, or an answer of GET /api/v1/audit?afterSequenceId=0. With NUMBER and HASH, the ledger must
also contain this entry. Take them from Sentinel or from your notes of an earlier check: whoever can write to the database can
compute a new chain, but not one that contains an entry which you already know.

The rules are in docs-site/actions/audit-and-compliance.md, so that you can write a check of your own.
"""

import hashlib
import json
import re
import sys

FIELDS = ("sequenceId", "entryId", "timestampUtc", "actor", "actorRole", "authMethod", "sourceIp", "action", "resourceType",
          "resourceId", "outcome", "detailsJson", "previousHash")


def hash_of(entry):
    whole, fraction = re.fullmatch(r"([^.+Z]+)(?:\.(\d+))?(?:\+00:00|Z)", entry["timestampUtc"]).groups()
    values = [str(entry[field]).replace("\\", "\\\\").replace("|", "\\|") for field in FIELDS]
    values[2] = f"{whole}.{(fraction or '').ljust(7, '0')}+00:00"
    return hashlib.sha256("|".join(values).encode()).hexdigest()


def read_cef(line):
    # A backslash protects the next character, so a name of a field only counts behind an unprotected "="
    parts = re.split(r"(?<!\\)\|", line, maxsplit=7)
    extension, unescape = {}, lambda text: re.sub(r"\\(.)", lambda m: {"n": "\n", "r": "\r"}.get(m[1], m[1]), text)
    names = list(re.finditer(r"(?:^| )(\w+)=", re.sub(r"\\.", "..", parts[7])))
    for name, following in zip(names, names[1:] + [None]):
        extension[name[1]] = unescape(parts[7][name.end():following.start() if following else None])
    # Empty actor metadata is omitted in CEF but hashed as empty strings.
    for field in ("spriv", "src", "cs3"):
        extension.setdefault(field, "")
    return {"sequenceId": int(extension["cn1"]), "entryId": extension["externalId"], "timestampUtc": extension["cs6"], "actor": extension["suser"],
            "actorRole": extension["spriv"], "authMethod": extension["cs3"], "sourceIp": extension["src"], "action": unescape(parts[4]),
            "resourceType": extension["cs1"], "resourceId": extension["cs2"], "outcome": extension["outcome"], "detailsJson": extension.get("msg", ""),
            "previousHash": extension["cs5"], "entryHash": extension["cs4"]}


def read(path):
    with open(path, encoding="utf-8", newline="\n") as file:
        text = file.read()
    stripped = text.lstrip("\ufeff")
    if stripped.startswith("Entry,"):
        sys.exit("A table (CSV) is for reading and cannot be checked. Use audit.jsonl, 'Export CEF' or GET /api/v1/audit?afterSequenceId=0.")
    if stripped.startswith(("CEF:", "# INCOMPLETE:")):
        entries = []
        for idx, raw in enumerate(stripped.split("\n"), start=1):
            line = raw.rstrip("\r")
            if not line.strip():
                continue
            if line.startswith("# INCOMPLETE:"):
                sys.exit(f"NOT VALID: Export is incomplete (line {idx}): {line}")
            if not line.startswith("CEF:"):
                sys.exit(f"NOT VALID: Unexpected non-CEF line at line {idx}: {line[:120]}")
            try:
                entries.append(read_cef(line))
            except (IndexError, KeyError, ValueError) as exc:
                sys.exit(f"NOT VALID: Malformed CEF entry at line {idx}: {exc}")
        return entries
    lines = [line for line in stripped.split("\n") if line.strip()]
    first = json.loads(lines[0]) if lines else {}
    return first["entries"] if "entries" in first else [json.loads(line) for line in lines]


def find_problem(entries, known=None):
    previous = None
    for entry in entries:
        number = entry["sequenceId"]
        if previous is None and number == 1 and entry["previousHash"] != "0" * 64:
            return f"Entry 1 has something in front of it."
        if previous is not None and number != previous["sequenceId"] + 1:
            return f"Entry {previous['sequenceId']} is followed by entry {number}."
        if previous is not None and entry["previousHash"] != previous["entryHash"]:
            return f"Entry {number} does not follow entry {previous['sequenceId']}. One of them is not the original."
        if hash_of(entry) != entry["entryHash"]:
            return f"Entry {number} was changed after it had been written."
        previous = entry
    if known and not any((entry["sequenceId"], entry["entryHash"]) == known for entry in entries):
        return f"Entry {known[0]} is missing or has another hash than the one you know. Either a backup was restored, then the ledger has an entry platform.restore, or this is not the same ledger."
    return None if entries else "There are no entries."


def main(arguments):
    if len(arguments) not in (1, 3):
        sys.exit(__doc__)
    entries = read(arguments[0])
    if problem := find_problem(entries, (int(arguments[1]), arguments[2].lower()) if len(arguments) == 3 else None):
        sys.exit(f"NOT VALID: {problem}")
    print(f"Valid: entries {entries[0]['sequenceId']} to {entries[-1]['sequenceId']}, {entries[0]['timestampUtc']} to {entries[-1]['timestampUtc']}.")
    print(f"Write this down for the next check: {entries[-1]['sequenceId']} {entries[-1]['entryHash']}")


if __name__ == "__main__":
    main(sys.argv[1:])
