#!/usr/bin/env python3
"""Checks the Sentinel ARM templates for mistakes that Azure only reports at deployment time."""

import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

# Logic Apps has no hashing or signing function. An unknown function name fails the whole deployment.
UNSUPPORTED_FUNCTIONS = re.compile(r"\b(hmac\w*|sha\d*|md5)\s*\(", re.IGNORECASE)


def strings(node):
    if isinstance(node, dict):
        for value in node.values():
            yield from strings(value)
    elif isinstance(node, list):
        for value in node:
            yield from strings(value)
    elif isinstance(node, str):
        yield node


def action_errors(actions, scope):
    for name, action in actions.items():
        for dependency in action.get("runAfter", {}):
            if dependency not in actions:
                yield f"{scope}/{name} runs after unknown action '{dependency}'"
        yield from action_errors(action.get("actions", {}), f"{scope}/{name}")
        yield from action_errors(action.get("else", {}).get("actions", {}), f"{scope}/{name}/else")


def template_errors(template):
    for resource in template.get("resources", []):
        if resource.get("type") != "Microsoft.Logic/workflows":
            continue
        definition = resource["properties"]["definition"]
        yield from action_errors(definition.get("actions", {}), "actions")

        names = set()
        pending = [definition.get("actions", {})]
        while pending:
            for name, action in pending.pop().items():
                names.add(name)
                pending += [action.get("actions", {}), action.get("else", {}).get("actions", {})]

        for text in strings(definition):
            if match := UNSUPPORTED_FUNCTIONS.search(text):
                yield f"'{match.group(1)}()' is not a Logic Apps function: {text[:80]}"
            for name in re.findall(r"\b(?:body|outputs|actions|result)\('([^']+)'\)", text):
                if name not in names:
                    yield f"expression refers to unknown action '{name}': {text[:80]}"


def main():
    failed = False
    for path in sorted((ROOT / "deploy" / "sentinel").glob("*.json")):
        try:
            errors = list(template_errors(json.loads(path.read_text(encoding="utf-8"))))
        except json.JSONDecodeError as error:
            errors = [f"invalid JSON: {error}"]
        for error in errors:
            print(f"FAIL {path.relative_to(ROOT)}: {error}")
        if not errors:
            print(f"ok   {path.relative_to(ROOT)}")
        failed |= bool(errors)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
