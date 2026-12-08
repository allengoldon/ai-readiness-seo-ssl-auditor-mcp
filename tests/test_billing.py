"""Offline unit tests for integer micro-USD PPE billing ledger and finite-budget guard."""

from __future__ import annotations

import asyncio
import sys
import unittest
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.billing import (
    BillingLedger,
    PPE_EVENT_PRICES_MICRO_USD,
    parse_max_total_charge_micro_usd,
)


@dataclass
class _MockSdkChargeResult:
    charged_count: int
    event_charge_limit_reached: bool = False


class TestBillingLedger(unittest.TestCase):
    def test_parse_budget_handles_infinity_nan_none_without_overflow(self) -> None:
        self.assertIsNone(parse_max_total_charge_micro_usd(None))
        self.assertIsNone(parse_max_total_charge_micro_usd(float("inf")))
        self.assertIsNone(parse_max_total_charge_micro_usd(float("-inf")))
        self.assertIsNone(parse_max_total_charge_micro_usd(float("nan")))
        self.assertIsNone(parse_max_total_charge_micro_usd("inf"))
        self.assertIsNone(parse_max_total_charge_micro_usd("Infinity"))
        self.assertIsNone(parse_max_total_charge_micro_usd(""))
        self.assertEqual(parse_max_total_charge_micro_usd(0), 0)
        self.assertEqual(parse_max_total_charge_micro_usd(-5.0), 0)
        self.assertEqual(parse_max_total_charge_micro_usd(0.025), 25_000)
        self.assertEqual(parse_max_total_charge_micro_usd("1.234567"), 1_234_567)

    def test_unlimited_inf_budget_exact_integer_accounting(self) -> None:
        ledger = BillingLedger(max_total_charge_usd=float("inf"))
        self.assertIsNone(ledger.max_budget_micro_usd)
        self.assertTrue(ledger.can_afford("apify-actor-start"))
        ledger.charge_sync("apify-actor-start", 1)
        ledger.charge_sync("domain-audited", 10)
        ledger.charge_sync("critical-issue-flagged", 3)

        expected_micro = (
            PPE_EVENT_PRICES_MICRO_USD["apify-actor-start"]
            + 10 * PPE_EVENT_PRICES_MICRO_USD["domain-audited"]
            + 3 * PPE_EVENT_PRICES_MICRO_USD["critical-issue-flagged"]
        )
        self.assertEqual(ledger.charged_micro_usd, expected_micro)
        summary = ledger.summary()
        self.assertTrue(summary["budgetUnlimited"])
        self.assertFalse(summary["budgetExhausted"])
        self.assertEqual(summary["totalChargedUsd"], 0.161)

    def test_finite_budget_enforces_exact_cap(self) -> None:
        # $0.022 = start ($0.005) + 1 domain ($0.015) + 1 critical ($0.002)
        ledger = BillingLedger(max_total_charge_usd=0.022)
        r1 = ledger.charge_sync("apify-actor-start", 1)
        self.assertEqual(r1.charged_count, 1)
        r2 = ledger.charge_sync("domain-audited", 1)
        self.assertEqual(r2.charged_count, 1)
        r3 = ledger.charge_sync("critical-issue-flagged", 3)
        self.assertEqual(r3.charged_count, 1)
        self.assertEqual(r3.skipped_count, 2)
        self.assertTrue(r3.limit_reached)
        self.assertEqual(ledger.remaining_micro_usd(), 0)
        self.assertFalse(ledger.can_afford("domain-audited", 1))

    def test_async_charge_respects_sdk_callback(self) -> None:
        async def _run() -> None:
            ledger = BillingLedger(max_total_charge_usd=float("inf"))
            calls = []

            async def mock_charge(event_name: str, count: int) -> _MockSdkChargeResult:
                calls.append((event_name, count))
                if event_name == "critical-issue-flagged":
                    return _MockSdkChargeResult(charged_count=1, event_charge_limit_reached=True)
                return _MockSdkChargeResult(charged_count=count, event_charge_limit_reached=False)

            await ledger.charge_async("apify-actor-start", 1, charge_callback=mock_charge)
            await ledger.charge_async("domain-audited", 1, charge_callback=mock_charge)
            crit = await ledger.charge_async(
                "critical-issue-flagged", 4, charge_callback=mock_charge
            )
            self.assertEqual(crit.charged_count, 1)
            self.assertEqual(crit.skipped_count, 3)
            self.assertTrue(ledger.budget_exhausted)
            self.assertEqual(calls[0], ("apify-actor-start", 1))
            self.assertEqual(ledger.charged_micro_usd, 22_000)

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
