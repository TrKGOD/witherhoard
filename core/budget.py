"""Atomic request-budget accounting shared by manual and orchestrated execution.

The framework used to decide "is there budget left?" by counting rows in
``active_request_log`` at each call site. That is a read, a decision and a write with a gap in
between: two workers could both read *19 of 20 spent* and both send a request. It also meant
the planner's idea of the budget and the broker's idea of it were separate pieces of code that
could — and did — disagree.

This module is the only place a request is charged. A caller *reserves* before it sends and
settles afterwards:

>>> ledger = BudgetLedger(connection)
>>> reservation = ledger.reserve(engagement_id, limits, task_id=task_id)   # may raise BudgetExhausted
>>> ...                                                                    # send the request
>>> ledger.mark_dispatched(reservation)                                    # it left the process
>>> ledger.settle(reservation)                                             # charge it

A reservation released *before* dispatch returns its units to the pool (nothing reached the
target). Once :meth:`mark_dispatched` has been called the units are charged even if the request
then fails, because the target already received it — the same reasoning the execution ledger
uses for ``RECONCILIATION_REQUIRED``.

When ``limits.max_requests_per_engagement`` is ``None`` there is no cumulative quota (the
default stated in ``CLAUDE.md``). Reservations are still recorded, so consumption is always
accurately persisted and auditable; they simply cannot be refused on quota grounds.
"""
from __future__ import annotations

from core.store import new_id, utc_now


class BudgetError(RuntimeError):
    """Raised when budget accounting is used incorrectly."""


class BudgetExhausted(BudgetError):
    """Raised when an explicitly configured per-engagement request quota is spent."""


class BudgetLedger:
    def __init__(self, connection, *, owner: str | None = None):
        self.connection = connection
        self.owner = owner or "budget-ledger"

    # -- internals ---------------------------------------------------------------------
    def _immediate(self):
        connection = self.connection

        class _Tx:
            def __enter__(inner):
                inner.nested = connection.in_transaction
                if not inner.nested:
                    connection.execute("BEGIN IMMEDIATE")
                return inner

            def __exit__(inner, exc_type, *_):
                if inner.nested:
                    return False
                if exc_type is None:
                    connection.commit()
                else:
                    connection.rollback()
                return False

        return _Tx()

    def _row(self, engagement_id: str):
        row = self.connection.execute(
            "SELECT reserved,spent FROM engagement_budget WHERE engagement_id=?",
            (engagement_id,)).fetchone()
        if row is None:
            return 0, 0
        return int(row["reserved"]), int(row["spent"])

    # -- reads -------------------------------------------------------------------------
    def consumption(self, engagement_id: str) -> dict:
        """What this engagement has spent and currently holds, including legacy rows.

        Engagements that ran before the ledger existed have requests only in
        ``active_request_log``; those are counted so a pre-existing engagement is not shown as
        having spent nothing.
        """
        reserved, spent = self._row(engagement_id)
        legacy = self.connection.execute(
            "SELECT COUNT(*) AS n FROM active_request_log WHERE engagement_id=?",
            (engagement_id,)).fetchone()["n"]
        ledger_backed = self.connection.execute(
            "SELECT COUNT(*) AS n FROM budget_reservations WHERE engagement_id=? AND status='spent'",
            (engagement_id,)).fetchone()["n"]
        # Requests logged by the broker before this ledger charged anything.
        unledgered = max(0, int(legacy) - int(ledger_backed))
        return {"engagement_id": engagement_id, "reserved": reserved,
                "spent": spent + unledgered, "ledger_spent": spent,
                "unledgered_requests": unledgered,
                "in_flight": reserved}

    def remaining(self, engagement_id: str, limits) -> int | None:
        """Units still available, or ``None`` when no cumulative quota is configured."""
        if limits.max_requests_per_engagement is None:
            return None
        usage = self.consumption(engagement_id)
        return max(0, limits.max_requests_per_engagement - usage["spent"] - usage["reserved"])

    # -- writes ------------------------------------------------------------------------
    def reserve(self, engagement_id: str, limits, *, units: int = 1,
                task_id: str | None = None) -> str:
        """Hold ``units`` of quota, or raise :class:`BudgetExhausted`.

        The read of current consumption and the write that claims it happen in one
        ``BEGIN IMMEDIATE`` transaction, so concurrent reservations serialise and the quota
        cannot be overspent no matter how many workers ask at once.
        """
        if not isinstance(units, int) or isinstance(units, bool) or units < 1:
            raise BudgetError("units must be a positive integer")
        reservation_id = new_id("budget")
        now = utc_now()
        with self._immediate():
            if self.connection.execute("SELECT 1 FROM engagements WHERE engagement_id=?",
                                       (engagement_id,)).fetchone() is None:
                raise BudgetError("Unknown engagement: " + str(engagement_id))
            quota = limits.max_requests_per_engagement
            if quota is not None:
                usage = self.consumption(engagement_id)
                available = quota - usage["spent"] - usage["reserved"]
                if available < units:
                    raise BudgetExhausted(
                        f"Per-engagement request quota is exhausted: {usage['spent']} spent, "
                        f"{usage['reserved']} in flight, quota {quota}")
            reserved, spent = self._row(engagement_id)
            self.connection.execute(
                """INSERT INTO engagement_budget(engagement_id,reserved,spent,updated_at)
                   VALUES(?,?,?,?) ON CONFLICT(engagement_id) DO UPDATE SET
                   reserved=engagement_budget.reserved+?,updated_at=excluded.updated_at""",
                (engagement_id, units, spent, now, units))
            self.connection.execute(
                """INSERT INTO budget_reservations(reservation_id,engagement_id,task_id,units,
                   status,dispatched,created_at) VALUES(?,?,?,?, 'held',0,?)""",
                (reservation_id, engagement_id, task_id, units, now))
        return reservation_id

    def mark_dispatched(self, reservation_id: str) -> None:
        """Record that the request left the process: its units are now owed regardless."""
        with self._immediate():
            updated = self.connection.execute(
                "UPDATE budget_reservations SET dispatched=1 WHERE reservation_id=? AND status='held'",
                (reservation_id,))
            if updated.rowcount != 1:
                raise BudgetError("Only a held reservation can be marked dispatched")

    def settle(self, reservation_id: str) -> dict:
        """Charge a held reservation: ``reserved`` falls, ``spent`` rises."""
        return self._settle(reservation_id, "spent")

    def release(self, reservation_id: str) -> dict:
        """Return a reservation's units to the pool.

        Refused once the request was dispatched: the target already saw it, so it is charged
        through :meth:`settle` instead. Callers that cannot tell should call :meth:`settle`.
        """
        with self._immediate():
            row = self.connection.execute(
                "SELECT dispatched,status FROM budget_reservations WHERE reservation_id=?",
                (reservation_id,)).fetchone()
            if row is None:
                raise BudgetError("Unknown reservation: " + str(reservation_id))
            if row["status"] != "held":
                raise BudgetError("Reservation is already " + row["status"])
            if row["dispatched"]:
                return self._settle_locked(reservation_id, "spent")
            return self._settle_locked(reservation_id, "released")

    def _settle(self, reservation_id: str, outcome: str) -> dict:
        with self._immediate():
            return self._settle_locked(reservation_id, outcome)

    def _settle_locked(self, reservation_id: str, outcome: str) -> dict:
        row = self.connection.execute(
            "SELECT engagement_id,units,status FROM budget_reservations WHERE reservation_id=?",
            (reservation_id,)).fetchone()
        if row is None:
            raise BudgetError("Unknown reservation: " + str(reservation_id))
        if row["status"] != "held":
            raise BudgetError("Reservation is already " + row["status"])
        units, engagement_id, now = int(row["units"]), row["engagement_id"], utc_now()
        updated = self.connection.execute(
            "UPDATE budget_reservations SET status=?,settled_at=? WHERE reservation_id=? AND status='held'",
            (outcome, now, reservation_id))
        if updated.rowcount != 1:
            raise BudgetError("Concurrent settlement lost the race for " + reservation_id)
        if outcome == "spent":
            self.connection.execute(
                """UPDATE engagement_budget SET reserved=MAX(0,reserved-?),spent=spent+?,
                   updated_at=? WHERE engagement_id=?""",
                (units, units, now, engagement_id))
        else:
            self.connection.execute(
                "UPDATE engagement_budget SET reserved=MAX(0,reserved-?),updated_at=? WHERE engagement_id=?",
                (units, now, engagement_id))
        return {"reservation_id": reservation_id, "status": outcome, "units": units}

    def reconcile_stale(self, engagement_id: str, *, max_age_seconds: float = 900.0) -> list[dict]:
        """Settle reservations whose worker died.

        A dispatched reservation is charged (the request may have reached the target); an
        undispatched one is released. Nothing is ever re-sent.
        """
        import time
        from datetime import datetime, timezone

        cutoff = time.time() - max_age_seconds
        rows = self.connection.execute(
            "SELECT reservation_id,created_at,dispatched FROM budget_reservations "
            "WHERE engagement_id=? AND status='held'", (engagement_id,)).fetchall()
        settled = []
        for row in rows:
            try:
                created = datetime.fromisoformat(row["created_at"].replace("Z", "+00:00"))
            except (ValueError, AttributeError):
                continue
            if created.replace(tzinfo=created.tzinfo or timezone.utc).timestamp() > cutoff:
                continue
            outcome = "spent" if row["dispatched"] else "released"
            try:
                settled.append(self._settle(row["reservation_id"], outcome))
            except BudgetError:
                continue
        return settled
