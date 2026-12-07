"""Multi-file mode of the Landlock MCP broker for exact-dev tasks."""

from __future__ import annotations

import json

import gaslux_opencode_workspace as broker

MAX_TASK = 256 * 1024
MAX_FILE = 24 * 1024
MAX_EDITS = 6
MAX_READ = 6000
MAX_INITIAL_SOURCE = 8000
MAX_INITIAL_UPSTREAM = 2800
MAX_TEST_REPLY = 8192


def schema(description, properties, required):
    return description, {
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": False,
    }


PATH = {"type": "string", "maxLength": 256}
EDIT_PROPERTIES = {
    "path": PATH,
    "expected_sha256": {"type": "string", "pattern": "^[a-f0-9]{64}$"},
    "before": {"type": "string", "maxLength": MAX_FILE},
    "after": {"type": "string", "maxLength": MAX_FILE},
}
MAX_BATCH_EDITS = 3
SCHEMAS = dict(
    broker.SCHEMAS,
    **{
        "inspect_task": schema(
            "Read the exact-dev task, available files and bounded editable preimages.", {}, []
        ),
        "read_candidate": schema(
            "Read an admitted repository file or staged edit. Continue using next_offset.",
            {"path": PATH, "offset": {"type": "integer", "minimum": 0}},
            ["path"],
        ),
        "replace_candidate": schema(
            "Replace a unique text block in an editable file. Use an empty before for a new file.",
            EDIT_PROPERTIES, list(EDIT_PROPERTIES),
        ),
        "replace_candidates": schema(
            "Atomically apply up to three related unique-file edits using exact preimages.",
            {"edits": {"type": "array", "minItems": 1, "maxItems": MAX_BATCH_EDITS,
                       "items": schema("Exact file edit", EDIT_PROPERTIES, list(EDIT_PROPERTIES))[1]}},
            ["edits"],
        ),
        "run_tests": schema(
            "Run the task's fixed offline tests on the current edits. Repair failures and rerun.",
            {},
            [],
        ),
        "search_source": schema(
            "Find a literal identifier in the admitted exact-dev and pinned upstream source.",
            {"query": {"type": "string", "minLength": 2, "maxLength": 100}},
            ["query"],
        ),
    },
)


def read_task(path):
    row = json.loads(broker.read_bounded(path, MAX_TASK))
    return row["task"], row["references"]


def digest(source):
    return broker.factory.sha256(source.encode("utf-8"))


def revision(updates):
    return digest(
        json.dumps({path: digest(source) for path, source in updates.items()}, sort_keys=True)
    )


class DevWorkspace(broker.Workspace):
    schemas = SCHEMAS

    def __init__(self, work, task, references, proof, test_socket):
        self.work, self.task, self.references = work, task, references
        self.socket = test_socket
        self.calls = self.edits = 0
        self.inspected = False
        self.read = set()
        self.updates = {}
        self.log({"event": "sandbox", "proof": proof})

    def call(self, name, args):
        self.calls += 1
        if self.calls > broker.MAX_CALLS or name not in self.schemas or type(args) is not dict:
            raise ValueError("TOOL_SCOPE")
        _, rules = self.schemas[name]
        if set(args) - rules["properties"].keys() or set(rules["required"]) - args.keys():
            raise ValueError("ARGUMENTS")
        if name == "inspect_task":
            self.inspected = True
            files = sorted(self.references.keys() | set(self.task["editable"]))
            # Return complete small editable files together, including the
            # empty preimage of new files. Larger files still require paged reads.
            preimages = {}
            remaining = MAX_INITIAL_SOURCE
            for path in sorted(self.task["editable"]):
                source = self.updates.get(path, self.references.get(path, ""))
                size = len(source.encode("utf-8"))
                if size > min(MAX_READ, remaining):
                    continue
                preimages[path] = {"source": source, "sha256": digest(source)}
                self.read.add(path)
                remaining -= size
            upstream = self.task.get("upstream", {}).get("file")
            excerpt = None
            if upstream in self.references:
                source = self.references[upstream]
                prefix = source[:MAX_INITIAL_UPSTREAM]
                excerpt = {"path": upstream, "source": prefix, "sha256": digest(source),
                           "next_offset": len(prefix) if len(prefix) < len(source) else None}
            self.log({"event": name})
            return dict(self.task, files=files, preimages=preimages, upstream_excerpt=excerpt)
        if not self.inspected:
            raise ValueError("INSPECT_FIRST")
        if name == "search_source":
            query = args["query"]
            if type(query) is not str or not 2 <= len(query) <= 100:
                raise ValueError("SEARCH_SCOPE")
            hits = []
            for path, source in sorted((self.references | self.updates).items()):
                for number, line in enumerate(source.splitlines(), 1):
                    if query.casefold() in line.casefold():
                        hits.append({"path": path, "line": number, "text": line[:180]})
                        if len(hits) == 12:
                            break
                if len(hits) == 12:
                    break
            self.log({"event": name})
            return {"matches": hits}
        if name == "run_tests":
            return self.run_tests()
        if name == "replace_candidates":
            changes = args["edits"]
            if (type(changes) is not list or not 1 <= len(changes) <= MAX_BATCH_EDITS
                    or self.edits + len(changes) > MAX_EDITS):
                raise ValueError("EDIT_SCOPE")
            staged, records = {}, []
            for change in changes:
                if type(change) is not dict or set(change) != set(EDIT_PROPERTIES):
                    raise ValueError("ARGUMENTS")
                path, updated, record = self.prepare_edit(change)
                if path in staged:
                    raise ValueError("DUPLICATE_EDIT_PATH")
                staged[path] = updated
                records.append(record)
            # Validate every preimage and the bounded journal before mutating
            # workspace state. An invalid item never leaves a partial batch.
            self.log({"event": name, "edits": records})
            self.updates.update(staged)
            self.edits += len(staged)
            return {"status": "EDITED", "sha256": {p: digest(v) for p, v in staged.items()}}
        path = args["path"]
        if type(path) is not str or (
            path not in self.references and path not in self.task["editable"]
        ):
            raise ValueError("FILE_SCOPE")
        source = self.updates.get(path, self.references.get(path, ""))
        current = digest(source)
        if name == "read_candidate":
            offset = args.get("offset", 0)
            if type(offset) is not int or not 0 <= offset <= len(source):
                raise ValueError("READ_SCOPE")
            self.read.add(path)
            self.log({"event": name, "path": path, "sha256": current})
            return {
                "source": source[offset : offset + MAX_READ],
                "sha256": current,
                "next_offset": offset + MAX_READ if offset + MAX_READ < len(source) else None,
            }
        path, updated, record = self.prepare_edit(args)
        self.log({"event": name, **record})
        self.updates[path] = updated
        self.edits += 1
        return {"status": "EDITED", "sha256": record["sha256"]}

    def prepare_edit(self, args):
        path = args["path"]
        if (type(path) is not str or path not in self.task["editable"] or path not in self.read
                or self.edits >= MAX_EDITS):
            raise ValueError("EDIT_SCOPE")
        source = self.updates.get(path, self.references.get(path, ""))
        current = digest(source)
        before, after = args["before"], args["after"]
        if (
            args["expected_sha256"] != current
            or type(before) is not str
            or type(after) is not str
            or (not source and before)
        ):
            raise ValueError("STALE_OR_AMBIGUOUS_EDIT")
        if source:
            start = source.find(before)
            if not before or start < 0 or source.find(before, start + 1) >= 0:
                raise ValueError("STALE_OR_AMBIGUOUS_EDIT")
        updated = source.replace(before, after, 1) if source else after
        if updated == source or not 0 < len(updated.encode("utf-8")) <= MAX_FILE or "\0" in updated:
            raise ValueError("EDIT_BYTES")
        return path, updated, {"path": path, "before": current, "sha256": digest(updated)}

    def run_tests(self):
        self.socket.sendall((json.dumps(self.updates, ensure_ascii=False) + "\n").encode("utf-8"))
        with self.socket.makefile("rb") as stream:
            raw = stream.readline(MAX_TEST_REPLY + 1)
        if not raw.endswith(b"\n") or len(raw) > MAX_TEST_REPLY:
            raise ValueError("TEST_REPLY")
        result = json.loads(raw)
        sha = revision(self.updates)
        self.log({"event": "run_tests", "sha256": sha, "status": result["status"]})
        return dict(result, sha256=sha)
