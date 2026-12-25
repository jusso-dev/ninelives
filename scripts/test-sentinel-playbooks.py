#!/usr/bin/env python3
"""Runs the Sentinel playbooks with stand-ins for Microsoft Graph, Key Vault, Sentinel and NineLives.

Azure reports a mistake in an expression only when a playbook runs, which is when a phishing email is waiting. This
interpreter knows the parts of the workflow language that the playbooks use, and fails on everything else.
"""

import base64
import json
import pathlib
import re
import sys
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parent.parent / "deploy" / "sentinel"
TOKEN = re.compile(r"\s*(?:(?P<text>'(?:[^']|'')*')|(?P<number>-?\d+)|(?P<name>[A-Za-z_$][\w$]*)|(?P<sign>\?\[|[\[\](),]))")
KEY = "key-from-the-vault"


class ExpressionFailed(Exception):
    """What Azure calls a failed template expression, for example a property of null."""


class Terminated(Exception):
    pass


class Expression:
    def __init__(self, text, flow):
        self.text, self.at, self.flow = text, 0, flow

    def next(self):
        match = TOKEN.match(self.text, self.at)
        return match.group(match.lastgroup) if match else None

    def take(self, expected=None):
        match = TOKEN.match(self.text, self.at)
        value = match.group(match.lastgroup) if match else None
        if value is None or (expected and value != expected):
            raise SyntaxError(f"{expected or 'a value'} expected in {self.text!r} at {self.at}")
        self.at = match.end()
        return match.lastgroup, value

    def evaluate(self):
        value = self.read()
        if self.text[self.at:].strip():
            raise SyntaxError(f"something follows the expression in {self.text!r}")
        return value

    def read(self):
        kind, word = self.take()
        if kind == "text":
            value = word[1:-1].replace("''", "'")
        elif kind == "number":
            value = int(word)
        elif word in ("true", "false", "null"):
            value = {"true": True, "false": False, "null": None}[word]
        else:
            value = self.flow.call(word, self.arguments())
        while self.next() in ("[", "?["):
            is_optional = self.take()[1] == "?["
            name = self.read()
            self.take("]")
            if value is None and is_optional:
                continue
            if not isinstance(value, (dict, list)) or (isinstance(value, dict) and name not in value and not is_optional):
                raise ExpressionFailed(f"no property {name!r} in {self.text!r}")
            value = value.get(name) if isinstance(value, dict) else value[name]
        return value

    def arguments(self):
        self.take("(")
        values = []
        while self.next() != ")":
            values.append(self.read())
            if self.next() == ",":
                self.take()
        self.take(")")
        return values


class Flow:
    """One run of a workflow."""

    def __init__(self, name, given, http, connection, trigger=None):
        template = json.loads((ROOT / name).read_text())
        self.definition = next(r for r in template["resources"] if r["type"] == "Microsoft.Logic/workflows")["properties"]["definition"]
        values = {key: given.get(key, spec.get("defaultValue")) for key, spec in template["parameters"].items()}
        self.parameters = {"$connections": {"azuresentinel": {"connectionId": "sentinel"}, "keyvault": {"connectionId": "vault"}}}
        for key, spec in self.definition["parameters"].items():
            if key != "$connections":
                self.parameters[key] = values[re.fullmatch(r"\[parameters\('(\w+)'\)\]", spec["defaultValue"])[1]]
        self.http, self.connection, self.trigger = http, connection, trigger
        self.outputs, self.variables, self.loops, self.filtered, self.status = {}, {}, {}, [], {}

    def call(self, name, arguments):
        functions = {
            "parameters": lambda key: self.parameters[key],
            "variables": lambda key: self.variables[key],
            "outputs": lambda action: self.outputs.get(action),
            "body": lambda action: (self.outputs.get(action) or {}).get("body"),
            "triggerBody": lambda: self.trigger,
            "items": lambda loop: self.loops[loop],
            "item": lambda: self.filtered[-1],
            "coalesce": lambda *values: next((v for v in values if v is not None), None),
            "createArray": lambda *values: list(values),
            "concat": lambda *values: "".join(str(v) for v in values),
            "join": lambda values, separator: separator.join(str(v) for v in values),
            "equals": lambda left, right: left == right,
            "toLower": lambda value: value.lower(),
            "empty": lambda value: not value,
            "not": lambda value: not value,
            "if": lambda condition, yes, no: yes if condition else no,
            "guid": lambda: "00000000-0000-0000-0000-000000000000",
            "encodeURIComponent": lambda value: urllib.parse.quote(value, safe="!'()*-._~"),
            "base64": lambda value: base64.b64encode(value.encode()).decode() if isinstance(value, str) else value["$content"],
        }
        if name not in functions:
            raise SyntaxError(f"the function {name}() is not known to this test")
        return functions[name](*arguments)

    def resolve(self, value):
        if isinstance(value, dict):
            return {key: self.resolve(v) for key, v in value.items()}
        if isinstance(value, list):
            return [self.resolve(v) for v in value]
        if not isinstance(value, str):
            return value
        if value.startswith("@") and not value.startswith("@{"):
            return Expression(value[1:], self).evaluate()

        def insert(match):
            part = Expression(match[1], self).evaluate()
            return part if isinstance(part, str) else "" if part is None else json.dumps(part)

        return re.sub(r"@\{((?:[^{}'}]|'(?:[^']|'')*')*)\}", insert, value)

    def run(self):
        try:
            return self.run_all(self.definition["actions"])
        except Terminated as end:
            return str(end)

    def run_all(self, actions):
        done = {}
        while len(done) < len(actions):
            ready = [n for n, a in actions.items() if n not in done and all(other in done for other in a["runAfter"])]
            if not ready:
                raise SyntaxError("actions wait for each other")
            for name in ready:
                wanted = actions[name]["runAfter"]
                try:
                    done[name] = self.act(name, actions[name]) if all(done[other] in states for other, states in wanted.items()) else "Skipped"
                except ExpressionFailed as error:
                    print(f"     {name}: {error}")
                    done[name] = "Failed"
        self.status.update(done)

        # A failure counts unless another action has waited for it and run
        handled = {other for name, a in actions.items() if done[name] != "Skipped" for other in a["runAfter"]}
        return "Failed" if any(state == "Failed" and name not in handled for name, state in done.items()) else "Succeeded"

    def act(self, name, action):
        kind, inputs = action["type"], action.get("inputs", {})
        if kind == "Foreach":
            states = []
            for item in self.resolve(action["foreach"]):
                self.loops[name] = item
                states.append(self.run_all(action["actions"]))
            return "Failed" if "Failed" in states else "Succeeded"
        if kind == "If":
            branch = action if self.holds(action["expression"]) else action.get("else", {})
            return self.run_all(branch.get("actions", {}))
        if kind == "Query":
            found = []
            for item in self.resolve(inputs["from"]):
                self.filtered.append(item)
                found += [item] if self.resolve(inputs["where"]) else []
                self.filtered.pop()
            self.outputs[name] = {"body": found}
        elif kind == "InitializeVariable":
            self.variables.update({v["name"]: v["value"] if not isinstance(v["value"], list) else list(v["value"]) for v in inputs["variables"]})
        elif kind == "IncrementVariable":
            self.variables[inputs["name"]] += self.resolve(inputs["value"])
        elif kind == "AppendToArrayVariable":
            self.variables[inputs["name"]].append(self.resolve(inputs["value"]))
        elif kind == "Compose":
            self.outputs[name] = self.resolve(inputs)
        elif kind == "ParseJson":
            self.outputs[name] = {"body": self.resolve(inputs["content"])}
        elif kind == "Terminate":
            raise Terminated(f"{inputs['runStatus']}: {self.resolve(inputs['runError']['message'])}")
        elif kind == "ApiConnection":
            self.outputs[name] = {"body": self.connection(self.resolve(inputs))}
        elif kind == "Http":
            request = self.resolve(inputs)
            status, body = self.http(request)
            self.outputs[name] = {"statusCode": status, "body": body} if status else {}
            return "Succeeded" if 200 <= status < 300 else "Failed"
        else:
            raise SyntaxError(f"the action type {kind} is not known to this test")
        return "Succeeded"

    def holds(self, condition):
        (name, value), = condition.items()
        if name in ("and", "or"):
            return (all if name == "and" else any)(self.holds(part) for part in value)
        if name == "not":
            return not self.holds(value)
        left, right = self.resolve(value)
        return {"equals": lambda: left == right, "greater": lambda: left > right, "greaterOrEquals": lambda: left >= right}[name]()


def reported_email(answer, source="From: Ana\r\n\r\nGr\u00fc\u00dfe"):
    """One run with one unread report. Returns how it ended, what became of the report and what NineLives got."""
    report, received = {"isRead": False, "categories": []}, []

    def http(request):
        address = urllib.parse.urlsplit(request["uri"])
        if address.netloc == "soar.example.com":
            assert request["headers"]["X-Api-Key"] == KEY and address.path == "/api/v1/artifacts/analyze"
            received.append(request["body"])
            return answer
        assert address.netloc == "graph.microsoft.com" and request["authentication"] == {"type": "ManagedServiceIdentity", "audience": "https://graph.microsoft.com"}
        mailbox = "/v1.0/users/phishing-reports%40contoso.com"
        if address.path == f"{mailbox}/mailFolders/inbox/messages":
            assert request["queries"]["$filter"].endswith("and isRead eq false") and request["queries"]["$top"] == 10
            return 200, {"value": [] if report["isRead"] else [{"id": "AA/Mk=", "subject": "3|a|b"}]}
        if address.path == f"{mailbox}/messages/AA%2FMk%3D/$value":
            assert report["isRead"], "a report has to be marked before it is analysed, or a slow answer analyses it twice"
            return (200, source) if source is not None else (404, {})
        assert (request["method"], address.path) == ("PATCH", f"{mailbox}/messages/AA%2FMk%3D"), request
        report.update(request["body"])
        return 200, {}

    flow = Flow("NineLives-Reported-Email.json", {"KeyVaultName": "vault", "ReportingMailbox": "phishing-reports@contoso.com"}, http, vault_and_sentinel)
    return flow.run(), report, received


def vault_and_sentinel(request):
    if request["path"].startswith("/secrets/"):
        return {"value": KEY}
    if request["path"].startswith("/Incidents/subscriptions/"):
        return {"name": "guid", "properties": {"incidentNumber": 7}}
    return {"/entities/url": {"URLs": [{"Url": "https://a.example.org/x"}]}, "/entities/filehash": {"FileHashes": [{"Value": "ab" * 32}]}, "/entities/ip": {"IPs": [{"Address": "203.0.113.9"}]}}.get(request["path"], {})


def incident(entities, verdict="Unknown"):
    received = []

    def http(request):
        received.append(request["body"])
        return 200, {"case": {"caseId": "CASE-1", "verdict": verdict, "riskScore": 90}, "sentinelWriteBack": {"commentPosted": True}}

    trigger = {"object": {"id": "/incidents/1", "name": "guid", "properties": {"title": "Reported", "incidentNumber": 7, "relatedEntities": entities}}, "workspaceInfo": {"SubscriptionId": "s"}}
    flow = Flow("NineLives-AutoTriage-Phishing.json", {"KeyVaultName": "vault"}, http, vault_and_sentinel, trigger)
    return flow.run(), received[0]["entities"], flow.status


def alert():
    received = []

    def http(request):
        received.append(request["body"])
        return 200, {}

    trigger = {"WorkspaceSubscriptionId": "s", "WorkspaceResourceGroup": "r", "WorkspaceId": "w", "SystemAlertId": "a", "AlertDisplayName": "Malware", "Entities": "[]"}
    given = {"KeyVaultName": "vault", "SentinelSubscriptionId": "s", "SentinelResourceGroupName": "r", "SentinelWorkspaceName": "w"}
    return Flow("NineLives-Malware-Detonation.json", given, http, vault_and_sentinel, trigger).run(), received[0]


def check(name, actual, expected):
    print(f"{'ok  ' if actual == expected else 'FAIL'} {name}" + ("" if actual == expected else f"\n     expected {expected}\n     actual   {actual}"))
    return actual == expected


def main():
    results = []
    end, report, received = reported_email((200, {"verdict": "Malicious", "caseId": "CASE-1"}))
    results.append(check("a report is analysed and gets the verdict", (end, report), ("Succeeded", {"isRead": True, "categories": ["NineLives: Malicious"]})))
    results.append(check("NineLives gets the source of the message", (base64.b64decode(received[0]["contentBase64"]).decode(), received[0]["runPhishingInspection"]), ("From: Ana\r\n\r\nGr\u00fc\u00dfe", True)))

    for reason, answer in {"is down": (0, None), "does not accept the key": (401, {}), "is busy": (503, {}), "is asked too often": (429, {})}.items():
        end, report, received = reported_email(answer)
        results.append(check(f"a report waits when NineLives {reason}", (end.startswith("Failed: 1 reports were not analysed"), report, len(received)), (True, {"isRead": False, "categories": []}, 1)))

    end, report, _ = reported_email((413, {}))
    results.append(check("a report that NineLives refuses is marked", (end[:7], report), ("Failed:", {"isRead": True, "categories": ["NineLives: not analysed"]})))
    end, report, received = reported_email((200, {}), source=None)
    results.append(check("a report that cannot be read waits", (end[:7], report, received), ("Failed:", {"isRead": False, "categories": []}, [])))

    mail = {"kind": "MailMessage", "properties": {"subject": "Your salary", "p2Sender": "hr@b.example.org", "senderIP": "203.0.113.5", "urls": ["https://c.example.org/1", "https://c.example.org/2"]}}
    end, entities, status = incident([mail, {"kind": "Mailbox", "properties": {}}, {"kind": "MailMessage", "properties": {}}], "Malicious")
    results.append(check("an incident passes on links, addresses and reported emails", (end, [(e["kind"], e["value"]) for e in entities]),
                         ("Succeeded", [("Url", "https://a.example.org/x"), ("Ip", "203.0.113.9"), ("Reported email", "Your salary"), ("Reported email", "without a subject")])))
    results.append(check("the sender and the links of the email are named", entities[2]["additionalData"], "Sender: hr@b.example.org (203.0.113.5). Links: https://c.example.org/1 https://c.example.org/2"))
    results.append(check("a malicious case raises the severity", status["Update_Sentinel_Incident_High_Severity"], "Succeeded"))
    results.append(check("an incident without entities is triaged", incident(None)[0], "Succeeded"))

    end, sent = alert()
    results.append(check("an alert passes on hashes and links of its incident", (end, sent["incidentId"], sent["incidentNumber"], sorted(e["value"] for e in sent["entities"])),
                         ("Succeeded", "guid", 7, ["ab" * 32, "https://a.example.org/x"])))
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
