"""Micro-USD integer pay-per-event billing ledger with finite-budget guard."""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Dict, Optional, Union

MICRO_USD_PER_USD = 1_000_000

PPE_EVENT_PRICES_MICRO_USD: Dict[str, int] = {
    "apify-actor-start": 5_000,       # $0.005
    "domain-audited": 15_000,         # $0.015
    "critical-issue-flagged": 2_000,  # $0.002
}

AsyncChargeCallback = Callable[[str, int], Awaitable[Any]]


def micro_usd_to_usd(micro_usd: int) -> float:
    """Convert integer micro-USD to rounded 6-decimal USD float."""
    return round(micro_usd / MICRO_USD_PER_USD, 6)


def parse_max_total_charge_micro_usd(
    raw_value: Union[None, int, float, str],
) -> Optional[int]:
    """Parse a max total charge budget into integer micro-USD or None (unlimited).

    Guards against Apify's default float('inf') / 'inf' budget values using
    math.isfinite() so converting to integer micro-USD never raises OverflowError.
    """
    if raw_value is None:
        return None
    if isinstance(raw_value, bool):
        raise ValueError("Budget value must be numeric or None, not bool.")
    if isinstance(raw_value, str):
        cleaned = raw_value.strip().lower()
        if cleaned in ("", "none", "null", "inf", "+inf", "infinity", "+infinity", "unlimited"):
            return None
        try:
            numeric = float(cleaned)
        except ValueError as exc:
            raise ValueError(f"Invalid max total charge USD value: {raw_value!r}") from exc
    elif isinstance(raw_value, (int, float)):
        numeric = float(raw_value)
    else:
        raise ValueError(f"Unsupported budget type: {type(raw_value).__name__}")

    if not math.isfinite(numeric):
        return None
    if numeric < 0:
        return 0
    return int(round(numeric * MICRO_USD_PER_USD))


@dataclass
class ChargeOutcome:
    """Outcome of a single pay-per-event charge attempt."""

    event_name: str
    requested_count: int
    charged_count: int
    skipped_count: int
    charged_micro_usd: int
    limit_reached: bool


class BillingLedger:
    """Deterministic integer micro-USD pay-per-event ledger."""

    def __init__(
        self,
        max_total_charge_usd: Union[None, int, float, str] = None,
        prices_micro_usd: Optional[Dict[str, int]] = None,
    ) -> None:
        self.prices_micro_usd: Dict[str, int] = dict(
            prices_micro_usd or PPE_EVENT_PRICES_MICRO_USD
        )
        self.max_budget_micro_usd: Optional[int] = parse_max_total_charge_micro_usd(
            max_total_charge_usd
        )
        self.charged_micro_usd: int = 0
        self.event_counts: Dict[str, int] = {k: 0 for k in self.prices_micro_usd}
        self.skipped_counts: Dict[str, int] = {k: 0 for k in self.prices_micro_usd}
        self.budget_exhausted: bool = False

    def unit_price_micro_usd(self, event_name: str) -> int:
        if event_name not in self.prices_micro_usd:
            raise KeyError(f"Unknown PPE event name: {event_name!r}")
        return self.prices_micro_usd[event_name]

    def remaining_micro_usd(self) -> Optional[int]:
        if self.max_budget_micro_usd is None:
            return None
        return max(0, self.max_budget_micro_usd - self.charged_micro_usd)

    def affordable_count(self, event_name: str, requested_count: int = 1) -> int:
        if requested_count <= 0:
            return 0
        unit_price = self.unit_price_micro_usd(event_name)
        remaining = self.remaining_micro_usd()
        if remaining is None:
            return requested_count
        if unit_price <= 0:
            return requested_count
        return min(requested_count, remaining // unit_price)

    def can_afford(self, event_name: str, count: int = 1) -> bool:
        return self.affordable_count(event_name, count) >= count

    def charge_sync(self, event_name: str, count: int = 1) -> ChargeOutcome:
        """Record a synchronous PPE charge respecting the micro-USD budget cap."""
        if count <= 0:
            return ChargeOutcome(event_name, 0, 0, 0, 0, self.budget_exhausted)
        unit_price = self.unit_price_micro_usd(event_name)
        allowed = self.affordable_count(event_name, count)
        skipped = count - allowed
        delta_micro = allowed * unit_price

        if allowed > 0:
            self.charged_micro_usd += delta_micro
            self.event_counts[event_name] = self.event_counts.get(event_name, 0) + allowed
        if skipped > 0:
            self.skipped_counts[event_name] = self.skipped_counts.get(event_name, 0) + skipped
            self.budget_exhausted = True

        return ChargeOutcome(
            event_name=event_name,
            requested_count=count,
            charged_count=allowed,
            skipped_count=skipped,
            charged_micro_usd=delta_micro,
            limit_reached=self.budget_exhausted,
        )

    async def charge_async(
        self,
        event_name: str,
        count: int = 1,
        charge_callback: Optional[AsyncChargeCallback] = None,
    ) -> ChargeOutcome:
        """Record a PPE charge and optionally invoke Apify's Actor.charge callback."""
        if count <= 0:
            return ChargeOutcome(event_name, 0, 0, 0, 0, self.budget_exhausted)

        unit_price = self.unit_price_micro_usd(event_name)
        allowed = self.affordable_count(event_name, count)
        if allowed <= 0:
            self.skipped_counts[event_name] = self.skipped_counts.get(event_name, 0) + count
            self.budget_exhausted = True
            return ChargeOutcome(event_name, count, 0, count, 0, True)

        actual_charged = allowed
        remote_limit_reached = False

        if charge_callback is not None:
            sdk_result = await charge_callback(event_name, allowed)
            if sdk_result is not None:
                charged_from_sdk = getattr(sdk_result, "charged_count", None)
                if isinstance(charged_from_sdk, int) and charged_from_sdk >= 0:
                    actual_charged = min(allowed, charged_from_sdk)
                if bool(getattr(sdk_result, "event_charge_limit_reached", False)):
                    remote_limit_reached = True

        skipped = count - actual_charged
        delta_micro = actual_charged * unit_price

        if actual_charged > 0:
            self.charged_micro_usd += delta_micro
            self.event_counts[event_name] = (
                self.event_counts.get(event_name, 0) + actual_charged
            )
        if skipped > 0 or remote_limit_reached:
            if skipped > 0:
                self.skipped_counts[event_name] = (
                    self.skipped_counts.get(event_name, 0) + skipped
                )
            self.budget_exhausted = True

        return ChargeOutcome(
            event_name=event_name,
            requested_count=count,
            charged_count=actual_charged,
            skipped_count=skipped,
            charged_micro_usd=delta_micro,
            limit_reached=self.budget_exhausted,
        )

    def summary(self) -> Dict[str, Any]:
        remaining = self.remaining_micro_usd()
        return {
            "currency": "USD",
            "totalChargedUsd": micro_usd_to_usd(self.charged_micro_usd),
            "totalChargedMicroUsd": self.charged_micro_usd,
            "maxBudgetUsd": (
                micro_usd_to_usd(self.max_budget_micro_usd)
                if self.max_budget_micro_usd is not None
                else None
            ),
            "remainingBudgetUsd": (
                micro_usd_to_usd(remaining) if remaining is not None else None
            ),
            "budgetUnlimited": self.max_budget_micro_usd is None,
            "budgetExhausted": self.budget_exhausted,
            "events": dict(self.event_counts),
            "skippedEvents": {k: v for k, v in self.skipped_counts.items() if v > 0},
            "pricingUsd": {
                k: micro_usd_to_usd(v) for k, v in self.prices_micro_usd.items()
            },
        }
