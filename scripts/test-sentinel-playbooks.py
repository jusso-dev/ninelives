#!/usr/bin/env python3
"""Runs the Sentinel playbooks with stand-ins for Microsoft Graph, Key Vault, Sentinel and NineLives.

Azure reports a mistake in an expression only when a playbook runs, which is when a phishing email is waiting. This
interpreter knows the parts of the workflow language that the playbooks use, and fails on everything else.
"""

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
        def typed(kinds, function):
            """Azure refuses null and other types, where Python would find a way."""
            def checked(*values):
                if not all(isinstance(value, kinds) for value in values):
                    raise ExpressionFailed(f"{name}() does not take {values!r}")
                return function(*values)
            return checked

        functions = {
            "parameters": lambda key: self.parameters[key],
            "variables": lambda key: self.variables[key],
            "outputs": lambda action: self.outputs.get(action),
            "body": lambda action: (self.outputs.get(action) or {}).get("body"),
            "triggerBody": lambda: self.trigger,
            "items": lambda loop: self.loops[loop],
            "item": lambda: self.filtered[-1],
            "coalesce": lambda *values: next((v for v in values if v is not None), None),
            "concat": typed(str, lambda *values: "".join(values)),
            "join": lambda values, separator: separator.join(str(v) for v in typed(list, lambda v: v)(values)),
            "reverse": typed(list, lambda values: values[::-1]),
            "union": typed(list, lambda *lists: list({json.dumps(item, sort_keys=True): item for item in sum(lists, [])}.values())),
            "max": typed(int, max),
            "sub": typed(int, lambda left, right: left - right),
            "div": typed(int, lambda left, right: left // right),
            "startsWith": typed(str, lambda text, start: text.lower().startswith(start.lower())),
            "take": lambda values, count: typed((str, list), lambda v: v)(values)[:count],
            "contains": lambda where, what: what in typed((str, list, dict), lambda v: v)(where),
            "equals": lambda left, right: left == right,
            "add": typed(int, lambda left, right: left + right),
            "string": lambda value: value if isinstance(value, str) else json.dumps(value),
            "json": typed(str, json.loads),
            "toLower": typed(str, str.lower),
            "empty": lambda value: not value,
            "not": typed(bool, lambda value: not value),
            "or": typed(bool, lambda *values: any(values)),
            "if": lambda condition, yes, no: yes if condition else no,
            "guid": lambda: "00000000-0000-0000-0000-000000000000",
            "utcNow": lambda: "2026-12-26T10:00:00.0000000Z",
            "addDays": lambda time, days, form: "2026-12-19T10:00:00Z" if (days, form) == (-7, "yyyy-MM-ddTHH:mm:ssZ") else None,
            "actions": lambda action: {"status": self.status[action]},
            "encodeURIComponent": typed(str, lambda value: urllib.parse.quote(value, safe="!'()*-._~")),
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
                self.status.update(done)
                wanted = actions[name]["runAfter"]
                try:
                    done[name] = self.act(name, actions[name]) if all(done[other] in states for other, states in wanted.items()) else "Skipped"
                except ExpressionFailed as error:
                    print(f"     {name}: {error}")
                    done[name] = "Failed"
        self.status.update(done)

        # The last action of each branch decides, or the ones before it when it was skipped
        def has_failed(name):
            return done[name] == "Failed" or (done[name] == "Skipped" and any(has_failed(other) for other in actions[name]["runAfter"]))

        waited_for = {other for a in actions.values() for other in a["runAfter"]}
        return "Failed" if any(has_failed(name) for name in actions if name not in waited_for) else "Succeeded"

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
            content = self.resolve(inputs["content"])
            check_schema(content, inputs["schema"], name)
            self.outputs[name] = {"body": content}
        elif kind == "Terminate":
            raise Terminated(f"{inputs['runStatus']}: {self.resolve(inputs['runError']['message'])}")
        elif kind == "ApiConnection":
            self.outputs[name] = {"body": self.connection(self.resolve(inputs))}
        elif kind == "Http":
            self.outputs.pop(name, None)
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
        return {"equals": lambda: left == right, "greater": lambda: left > right, "less": lambda: left < right, "contains": lambda: self.call("contains", [left, right])}[name]()


def check_schema(value, schema, where):
    kinds = {"object": dict, "array": list, "string": str, "integer": int, "boolean": bool, "null": type(None)}
    allowed = schema.get("type", list(kinds))
    allowed = [allowed] if isinstance(allowed, str) else allowed
    if not isinstance(value, tuple(kinds[k] for k in allowed)) or (isinstance(value, bool) and "boolean" not in allowed):
        raise ExpressionFailed(f"{where} expects {allowed} and not {value!r}")
    for key, inner in schema.get("properties", {}).items():
        if isinstance(value, dict) and key in value:
            check_schema(value[key], inner, f"{where}.{key}")
    for item in value if isinstance(value, list) else []:
        check_schema(item, schema.get("items", {}), where)


class Mailbox:
    """A stand-in for Graph and NineLives. Reports are named by letters, the oldest first."""

    def __init__(self, reports, answers=None, ready=(200, {"permissions": ["cases:read", "artifacts:analyze"]})):
        self.reports = {name: dict(report) for name, report in reports.items()}
        self.answers, self.ready, self.received, self.refused = answers or {}, ready, [], set()

    def http(self, request):
        address = urllib.parse.urlsplit(request["uri"])
        if address.netloc == "soar.example.com":
            assert request["headers"]["X-Api-Key"] == KEY
            if address.path == "/api/v1/auth/status":
                return self.ready
            assert address.path == "/api/v1/artifacts/analyze" and request["headers"]["Content-Type"] == "message/rfc822"
            # Without a name of its own, a report whose answer was lost would be a second case after the next run
            assert request["queries"] == {"externalId": f"<{request['body'].removeprefix('source of ')}@mail.example.com>", "fileName": "user-report.eml", "runPhishingInspection": "true"}
            self.received.append(request["body"])
            return self.answers.get(request["body"], (200, {"verdict": "Benign"}))
        assert address.netloc == "graph.microsoft.com" and request["authentication"] == {"type": "ManagedServiceIdentity", "audience": "https://graph.microsoft.com"}
        user = "/v1.0/users/phishing-reports%40contoso.com"
        if address.path == f"{user}/mailFolders/inbox/messages":
            week = "receivedDateTime ge 2026-12-19T10:00:00Z"
            is_unread = request["queries"]["$filter"] == f"{week} and isRead eq false"
            assert is_unread or request["queries"]["$filter"] == f"{week} and isRead eq true"
            is_newest_first = request["queries"]["$orderby"] == "receivedDateTime desc"
            assert request["queries"]["$orderby"] in ("receivedDateTime", "receivedDateTime desc") and (is_unread or is_newest_first) and request["queries"]["$select"] == "id,categories,internetMessageId" and request["queries"]["$top"] == ("50" if is_unread and is_newest_first else "1000")
            found = [{"id": f"{name}/k=", "internetMessageId": f"<{name}@mail.example.com>", "categories": list(report["categories"])} for name, report in self.reports.items() if is_unread != bool(report.get("isRead"))]
            return 200, {"value": (found[::-1] if is_newest_first else found)[:int(request["queries"]["$top"])]}
        name = urllib.parse.unquote(address.path.removeprefix(f"{user}/messages/").removesuffix("/$value")).removesuffix("/k=")
        if request["method"] == "GET":
            assert "in progress" in self.reports[name]["categories"][-1], "a report has to be marked before it is analysed, or a slow answer analyses it for ever"
            return (404, {}) if "gone" in self.reports[name] else (200, f"source of {name}")
        if name in self.refused:
            return 403, {}
        self.reports[name].update(request["body"])
        return 200, {}

    def run(self):
        return Flow("NineLives-Reported-Email.json", {"KeyVaultName": "vault", "ReportingMailbox": "phishing-reports@contoso.com"}, self.http, vault_and_sentinel).run()

    def state(self):
        return " ".join(f"{name}:{','.join(report['categories']).removeprefix('NineLives: ')}{'' if report.get('isRead') else '*'}" for name, report in self.reports.items())


NEW = {"categories": []}


def reported_emails():
    box = Mailbox({"a": NEW, "b": {"categories": ["Green"], "isRead": True}, "c": {"categories": ["NineLives: Malicious"], "isRead": True}}, {"source of a": (200, {"verdict": "Suspicious"})})
    yield check("new reports are analysed, also when somebody has read them", (box.run(), box.state(), box.received), ("Succeeded", "a:Suspicious b:Green,NineLives: Benign c:Malicious", ["source of a", "source of b"]))

    for reason, ready in {"is down": (0, None), "does not know the key": (200, {"permissions": []}), "has another address": (404, "<html>")}.items():
        box = Mailbox({"a": NEW}, ready=ready)
        end = [box.run() for _ in range(5)][-1]
        yield check(f"reports are left alone while NineLives {reason}", (end[:7].rstrip(":"), box.state(), box.received), ("Failed", "a:*", []))

    for reason, answer in {"is busy": (503, {}), "is asked too often": (429, {})}.items():
        box = Mailbox({"a": NEW, "b": {"categories": ["NineLives: in progress (2)"]}}, {"source of a": answer, "source of b": answer})
        end = [box.run() for _ in range(5)][-1]
        yield check(f"no attempt counts while NineLives {reason}", (end[:7], box.state(), len(box.received)), ("Failed:", "a:* b:in progress (2)*", 10))

    box = Mailbox({"a": NEW, "b": NEW}, {"source of a": (0, None)})
    states = [(box.run().split(':')[0], box.state()) for _ in range(5)]
    yield check("a report that never gets an answer is given up", (states, box.received.count("source of a")),
                ([("Failed", "a:in progress (1)* b:Benign"), ("Failed", "a:in progress (2)* b:Benign"), ("Failed", "a:in progress (3)* b:Benign"), ("Failed", "a:not analysed* b:Benign"), ("Succeeded", "a:not analysed* b:Benign")], 3))

    box = Mailbox({**{f"old{i}": {"categories": ["NineLives: in progress (1)"]} for i in range(12)}, "new": NEW}, {f"source of old{i}": (0, None) for i in range(12)})
    box.run()
    yield check("new reports do not wait for those that fail", (box.received[0], len(box.received), box.state()[-11:]), ("source of new", 10, " new:Benign"))

    box = Mailbox({"old": {"categories": ["NineLives: in progress (1)"]}, **{f"new{i}": NEW for i in range(40)}})
    box.run()
    yield check("those that failed do not wait for new ones", box.state()[:10], "old:Benign")

    box = Mailbox({"first": NEW, **{f"r{i}": {"categories": ["NineLives: Benign"], "isRead": True} for i in range(500)}, **{f"n{i}": NEW for i in range(1200)}})
    box.run()
    yield check("the oldest report is found among thousands", box.received[0], "source of first")

    # A campaign that everybody reports, some of which an analyst has opened already, and one other report behind it
    box = Mailbox({**{f"junk{i}": NEW for i in range(1200)}, **{f"seen{i}": {"categories": [], "isRead": True} for i in range(40)}, "real": NEW})
    box.run()
    yield check("the newest report does not wait behind a thousand others", ("source of real" in box.received, "source of junk0" in box.received), (True, True))

    for status in (400, 413, 415):
        box = Mailbox({"a": NEW}, {"source of a": (status, {})})
        yield check(f"a report that NineLives refuses with {status} is marked", (box.run()[:7], box.state()), ("Failed:", "a:not analysed*"))

    box = Mailbox({"a": {**NEW, "gone": True}, "b": NEW})
    yield check("a report that cannot be read does not stop the others", (box.run()[:7], box.state()), ("Failed:", "a:in progress (1)* b:Benign"))

    box = Mailbox({"a": NEW, "b": NEW})
    box.refused = {"a", "b"}
    yield check("a run without access to the mailbox fails", (box.run()[:7], box.state(), box.received), ("Failed:", "a:* b:*", []))


def vault_and_sentinel(request):
    if request["path"].startswith("/secrets/"):
        return {"value": KEY}
    if request["path"].startswith("/Incidents/subscriptions/"):
        return {"name": "guid", "properties": {"incidentNumber": 7}}
    return {"/entities/url": {"URLs": [{"Url": "https://a.example.org/x"}]}, "/entities/filehash": {"FileHashes": [{"Value": "ab" * 32}]}, "/entities/ip": {"IPs": [{"Address": "203.0.113.9"}]}}.get(request["path"], {})


def incident(entities, verdict="Unknown", write_back=None):
    received = []

    def http(request):
        received.append(request["body"])
        return 200, {"case": {"caseId": "CASE-1", "verdict": verdict, "riskScore": 90}, "sentinelWriteBack": write_back}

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
    results = list(reported_emails())
    submission = {"kind": "SubmissionMail", "properties": {"subject": "Your salary", "sender": "hr@b.example.org", "senderIp": "203.0.113.5", "submitter": "ana@contoso.com"}}
    mail = {"kind": "MailMessage", "properties": {"subject": "Your salary", "p2Sender": "hr@b.example.org", "senderIP": "203.0.113.5", "urls": ["https://c.example.org/1", "https://c.example.org/2"]}}
    end, entities, status = incident([mail, {"kind": "Mailbox", "properties": {}}, {"kind": "MailMessage", "properties": {}}], "Malicious", {"commentPosted": True})
    results.append(check("an incident passes on links, addresses and reported emails", (end, [(e["kind"], e["value"]) for e in entities]),
                         ("Succeeded", [("Url", "https://a.example.org/x"), ("Ip", "203.0.113.9"), ("Reported email", "Your salary"), ("Reported email", "without a subject")])))
    results.append(check("the sender and the links of the email are named", entities[2]["additionalData"], "Sender: hr@b.example.org (203.0.113.5). Links: https://c.example.org/1 https://c.example.org/2"))
    results.append(check("a malicious case raises the severity", status["Update_Sentinel_Incident_High_Severity"], "Succeeded"))
    results.append(check("an incident without entities is triaged", incident(None)[0], "Succeeded"))

    results.append(check("an incident that was sent before is updated as well", incident([mail], "Malicious", None)[2]["Update_Sentinel_Incident_High_Severity"], "Succeeded"))
    results.append(check("a submission of a user is passed on", incident([submission])[1][-1], {"kind": "Reported email", "value": "Your salary", "additionalData": "Sender: hr@b.example.org (203.0.113.5). Links: "}))

    found = [{"kind": "FileHash", "properties": {"hashValue": "cd" * 32, "algorithm": "SHA256"}}, {"kind": "DnsResolution", "properties": {"domainName": "c.example.org"}}, {"kind": "Host", "properties": {"hostName": "pc-1"}}, {"properties": {}}]
    results.append(check("hashes and domains are passed on, and computers are not", sorted((e["kind"], e["value"]) for e in incident(found)[1] if e["kind"] in ("FileHash", "Domain", "Host")),
                         [("Domain", "c.example.org"), ("FileHash", "cd" * 32)]))

    end, sent = alert()
    results.append(check("an alert passes on the hashes, links and addresses of its incident", (end, sent["incidentId"], sent["incidentNumber"], sorted(e["value"] for e in sent["entities"])),
                         ("Succeeded", "guid", 7, ["203.0.113.9", "ab" * 32, "https://a.example.org/x"])))
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
