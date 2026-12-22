"""SDK errors for ClipLedger packaging and ledger writes."""


class ClipLedgerError(Exception):
    """The session, policy, or ledger cannot be used as requested."""


class ClipBlocked(ClipLedgerError):
    """Packaging was refused by a ClipLedger invariant."""

    def __init__(self, blocked_by_invariant, problems, result=None):
        self.blocked_by_invariant = blocked_by_invariant
        self.problems = list(problems or [])
        self.result = result
        detail = "; ".join(self.problems) if self.problems else blocked_by_invariant
        super().__init__(f"{blocked_by_invariant}: {detail}")
