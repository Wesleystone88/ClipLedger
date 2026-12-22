"""Locate and import the repository reference tools.

The SDK reuses ``taint_check``, ``redactor``, ``clip_builder``,
``verify_ledger``, and optional ``sign_receipt`` so packaging stays aligned
with the reference implementation. ``jsonschema`` is imported by those
modules; when it is not installed the SDK registers a no-op validator so
the protocol logic can still run. Schema extras remain optional.
"""
from __future__ import annotations

import importlib
import os
import sys
import types
from pathlib import Path

from clipledger.errors import ClipLedgerError

_LOADED = False
_ROOT = None
clip_builder = None
taint_check = None
redactor = None
verify_ledger = None
sign_receipt = None


def repo_root():
    """Return the ClipLedger checkout that holds ``reference/`` and ``schemas/``."""
    global _ROOT
    if _ROOT is not None:
        return _ROOT
    env = os.environ.get("CLIPLEDGER_ROOT")
    candidates = []
    if env:
        candidates.append(Path(env))
    here = Path(__file__).resolve()
    candidates.extend(here.parents)
    cwd = Path.cwd().resolve()
    candidates.append(cwd)
    candidates.extend(cwd.parents)
    seen = set()
    for candidate in candidates:
        if candidate in seen:
            continue
        seen.add(candidate)
        if (candidate / "reference" / "clip_builder.py").is_file() and (
            candidate / "schemas" / "clip-envelope.json"
        ).is_file():
            _ROOT = candidate
            return _ROOT
    raise ClipLedgerError(
        "cannot find ClipLedger reference/ and schemas/; "
        "run from a checkout or set CLIPLEDGER_ROOT"
    )


def _install_jsonschema_stub():
    """Allow reference modules to import when jsonschema is not installed."""
    if "jsonschema" in sys.modules:
        return
    try:
        importlib.import_module("jsonschema")
        return
    except ImportError:
        pass

    class _Validator:
        FORMAT_CHECKER = None

        def __init__(self, schema, format_checker=None):
            self.schema = schema
            self.format_checker = format_checker

        def iter_errors(self, instance):
            return iter(())

        def validate(self, instance):
            return None

        @classmethod
        def check_schema(cls, schema):
            return None

    stub = types.ModuleType("jsonschema")
    stub.Draft202012Validator = _Validator
    exceptions = types.ModuleType("jsonschema.exceptions")

    class SchemaError(Exception):
        def __init__(self, message=""):
            self.message = message
            super().__init__(message)

    exceptions.SchemaError = SchemaError
    stub.exceptions = exceptions
    sys.modules["jsonschema"] = stub
    sys.modules["jsonschema.exceptions"] = exceptions


def load_reference():
    """Import the reference modules, adding ``reference/`` to ``sys.path``."""
    global _LOADED, clip_builder, taint_check, redactor, verify_ledger
    if _LOADED:
        return
    root = repo_root()
    reference = str(root / "reference")
    if reference not in sys.path:
        sys.path.insert(0, reference)
    _install_jsonschema_stub()
    clip_builder = importlib.import_module("clip_builder")
    taint_check = importlib.import_module("taint_check")
    redactor = importlib.import_module("redactor")
    verify_ledger = importlib.import_module("verify_ledger")
    _LOADED = True


def load_signer():
    """Import optional Ed25519 helpers. Requires the ``sign`` extra."""
    global sign_receipt
    load_reference()
    if sign_receipt is not None:
        return sign_receipt
    try:
        sign_receipt = importlib.import_module("sign_receipt")
    except ImportError as exc:
        raise ClipLedgerError(
            "Ed25519 signing needs the cryptography package; "
            'install clipledger[sign] or pip install cryptography'
        ) from exc
    return sign_receipt


def schema_available():
    """True when the real jsonschema package is importable."""
    module = sys.modules.get("jsonschema")
    if module is not None and getattr(module, "__file__", None):
        return True
    try:
        importlib.import_module("jsonschema")
    except ImportError:
        return False
    module = sys.modules.get("jsonschema")
    return bool(module is not None and getattr(module, "__file__", None))
