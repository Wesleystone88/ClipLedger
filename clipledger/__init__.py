"""ClipLedger drop-in SDK for clipledger/0.1.

Instrument an existing agent, LLM, or MCP tool loop without hand-building
JSON. The package has no required third-party runtime dependencies.
``jsonschema`` and ``cryptography`` stay optional extras.
"""

from clipledger.errors import ClipBlocked, ClipLedgerError
from clipledger.policy import TIERS, thread_policy, user_override
from clipledger.session import ClipLedgerSession, ClipPreview, ClipResult

__all__ = [
    "ClipBlocked",
    "ClipLedgerError",
    "ClipLedgerSession",
    "ClipPreview",
    "ClipResult",
    "TIERS",
    "thread_policy",
    "user_override",
]

__version__ = "0.1.0"
