#!/usr/bin/env python3
"""Validate every example against the matching JSON Schema Draft 2020-12.

Walks schemas/ and examples/ so a newly added file is checked instead of
skipped. Each schema must declare Draft 2020-12 and pass
Draft202012Validator.check_schema. Each example document is then validated
with the format checker, which enforces date-time.

JSON files are one document. JSON Lines files are one document per line.
Python files in ``examples/`` (such as ``sdk_quickstart.py``) are runnable
SDK samples, not protocol documents, and are skipped. A raw agent trace
(``trace_kind`` of ``agent-trace``, and no ``clip_id``, ``policy_id``, or
``entry_id``) is an input for ``reference/clip_builder.py``, not a protocol
document. It is shape-checked and is not matched to a schema.
Matching uses a field the schema requires, and ledger entries are tested
first because those lines also carry clip_id:

  entry_id or entry_type -> schemas/ledger-entry.json
  policy_id              -> schemas/scope-policy.json
  clip_id                -> schemas/clip-envelope.json

Usage: python3 scripts/validate_examples.py
"""
import json
import sys
from pathlib import Path

import jsonschema

DRAFT = "https://json-schema.org/draft/2020-12/schema"
FORMAT = jsonschema.Draft202012Validator.FORMAT_CHECKER
# Ledger lines also contain clip_id, so entry markers are tested first.
MATCH_ORDER = (
    ("ledger-entry", ("entry_id", "entry_type")),
    ("scope-policy", ("policy_id",)),
    ("clip-envelope", ("clip_id",)),
)


def main():
    root = Path(__file__).resolve().parent.parent
    problems, summary, details = validate_tree(root)
    if problems:
        print("\n".join(problems), file=sys.stderr)
        sys.exit(1)
    print("\n".join(details))
    print(summary)


def validate_tree(root):
    problems = []
    if "date-time" not in FORMAT.checkers:
        problems.append(
            "jsonschema format checker cannot validate date-time; "
            'install jsonschema[format]'
        )
        return problems, "", []

    schema_paths = _files(root / "schemas", problems, "schemas")
    example_paths = _files(root / "examples", problems, "examples")
    if problems:
        return problems, "", []

    validators = {}
    for path in schema_paths:
        if path.suffix != ".json":
            problems.append(f"{_rel(root, path)}: schema files must be .json")
            continue
        try:
            schema = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as err:
            problems.append(f"{_rel(root, path)}: invalid JSON ({err})")
            continue
        if schema.get("$schema") != DRAFT:
            problems.append(
                f"{_rel(root, path)}: $schema must be {DRAFT}"
            )
            continue
        try:
            jsonschema.Draft202012Validator.check_schema(schema)
        except jsonschema.exceptions.SchemaError as err:
            problems.append(f"{_rel(root, path)}: not a valid schema ({err.message})")
            continue
        validators[path.stem] = jsonschema.Draft202012Validator(
            schema, format_checker=FORMAT
        )

    counts = {name: 0 for name in validators}
    details = []
    for path in example_paths:
        for label, doc in _documents(root, path, problems):
            if not isinstance(doc, dict):
                problems.append(f"{label}: expected a JSON object")
                continue
            if _is_raw_trace(doc):
                raw_problems = _raw_trace_problems(label, doc)
                if raw_problems:
                    problems.extend(raw_problems)
                    continue
                counts["raw-trace"] = counts.get("raw-trace", 0) + 1
                details.append(f"{label} -> raw agent trace (reference/clip_builder.py input)")
                continue
            name = _schema_name(doc)
            if name is None:
                problems.append(
                    f"{label}: no matching schema "
                    "(expected clip_id, entry_id, or policy_id)"
                )
                continue
            validator = validators.get(name)
            if validator is None:
                problems.append(f"{label}: matches schemas/{name}.json, which is missing")
                continue
            errors = sorted(
                validator.iter_errors(doc), key=lambda err: list(err.absolute_path)
            )
            if errors:
                for err in errors:
                    where = "/".join(map(str, err.absolute_path)) or "<root>"
                    message = " ".join(err.message.split())
                    if len(message) > 180:
                        message = message[:177] + "..."
                    problems.append(
                        f"{label}: schemas/{name}.json {where}: {message}"
                    )
                continue
            counts[name] = counts.get(name, 0) + 1
            details.append(f"{label} -> schemas/{name}.json")

    if problems:
        return problems, "", []

    if not any(counts.values()):
        return ["examples/ did not contain a document to validate"], "", []

    schema_list = ", ".join(sorted(validators))
    example_list = ", ".join(
        f"{count} {name}" for name, count in sorted(counts.items()) if count
    )
    summary = (
        f"schemas: {len(validators)} Draft 2020-12 schemas OK ({schema_list}); "
        f"examples: {example_list} OK"
    )
    checked = [f"schemas/{name}.json" for name in sorted(validators)]
    details = [f"checked {', '.join(checked)}"] + details
    return [], summary, details


def _files(directory, problems, label):
    if not directory.is_dir():
        problems.append(f"{label}/ directory is missing")
        return []
    paths = []
    for path in sorted(directory.iterdir()):
        if path.is_dir():
            problems.append(f"{label}/{path.name}: unexpected directory")
            continue
        if path.suffix == ".py":
            continue
        paths.append(path)
    if not paths:
        problems.append(f"{label}/ has no files")
    return paths


def _documents(root, path, problems):
    rel = _rel(root, path)
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeError as err:
        problems.append(f"{rel}: not UTF-8 ({err})")
        return []
    if path.suffix == ".jsonl":
        docs = []
        saw_error = False
        for number, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            try:
                docs.append((f"{rel}:{number}", json.loads(line)))
            except json.JSONDecodeError as err:
                problems.append(f"{rel}:{number}: invalid JSON ({err})")
                saw_error = True
        if not docs and not saw_error:
            problems.append(f"{rel}: no entries")
        return docs
    if path.suffix == ".json":
        try:
            return [(rel, json.loads(text))]
        except json.JSONDecodeError as err:
            problems.append(f"{rel}: invalid JSON ({err})")
            return []
    problems.append(f"{rel}: example files must be .json or .jsonl")
    return []


def _is_raw_trace(doc):
    return (
        isinstance(doc, dict)
        and doc.get("trace_kind") == "agent-trace"
        and "clip_id" not in doc
        and "policy_id" not in doc
        and "entry_id" not in doc
    )


def _raw_trace_problems(label, doc):
    """Light shape check so a checked-in builder input cannot rot."""
    problems = []
    run = doc.get("run")
    if not isinstance(run, dict) or run.get("kind") not in (
        "interactive", "routine_wake", "background_run",
    ):
        problems.append(f"{label}: raw trace run.kind is missing or unknown")
    if not isinstance(doc.get("turns"), list):
        problems.append(f"{label}: raw trace turns must be a list")
    if "tool_steps" in doc and not isinstance(doc["tool_steps"], list):
        problems.append(f"{label}: raw trace tool_steps must be a list")
    flag = doc.get("flag")
    triggers = ("user_disengagement_flag", "user_manual_selection", "user_bug_report")
    if not isinstance(flag, dict) or flag.get("trigger") not in triggers:
        problems.append(f"{label}: raw trace flag.trigger must be an explicit user action")
    if not isinstance(doc.get("captured_at"), str) or not doc["captured_at"]:
        problems.append(f"{label}: raw trace captured_at must be an RFC 3339 timestamp")
    return problems


def _schema_name(doc):
    if not isinstance(doc, dict):
        return None
    for name, keys in MATCH_ORDER:
        if any(key in doc for key in keys):
            return name
    return None


def _rel(root, path):
    return str(path.relative_to(root))


if __name__ == "__main__":
    main()
