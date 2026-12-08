"""Static verification of Apify cloud schema rules, PPE consistency, and package hygiene."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.billing import MICRO_USD_PER_USD, PPE_EVENT_PRICES_MICRO_USD

ACTOR_DIR = PROJECT_ROOT / ".actor"


class TestActorSchemasAndPackaging(unittest.TestCase):
    def test_actor_json_valid(self) -> None:
        data = json.loads((ACTOR_DIR / "actor.json").read_text(encoding="utf-8"))
        self.assertEqual(data["actorSpecification"], 1)
        self.assertEqual(data["name"], "ai-readiness-seo-ssl-auditor-mcp")
        self.assertTrue((ACTOR_DIR / data["input"]).exists())
        self.assertTrue((ACTOR_DIR / data["output"]).exists())
        self.assertTrue((ACTOR_DIR / data["dockerfile"]).exists())
        self.assertTrue((ACTOR_DIR / data["storages"]["dataset"]).exists())

    def test_input_schema_string_list_has_no_items_and_valid_prefill(self) -> None:
        schema = json.loads((ACTOR_DIR / "input_schema.json").read_text(encoding="utf-8"))
        self.assertEqual(schema["type"], "object")
        self.assertEqual(schema["schemaVersion"], 1)
        props = schema["properties"]
        self.assertIn("urls", props)

        for prop_name, prop_def in props.items():
            if prop_def.get("editor") == "stringList":
                self.assertNotIn(
                    "items",
                    prop_def,
                    f"Apify cloud schema rejects 'items' on stringList field {prop_name!r}",
                )

        urls_prop = props["urls"]
        self.assertEqual(urls_prop["editor"], "stringList")
        self.assertIsInstance(urls_prop.get("prefill"), list)
        self.assertGreaterEqual(len(urls_prop["prefill"]), 2)
        for url in urls_prop["prefill"]:
            self.assertTrue(url.startswith("https://"))

    def test_output_schema_root_has_type_object(self) -> None:
        schema = json.loads((ACTOR_DIR / "output_schema.json").read_text(encoding="utf-8"))
        self.assertEqual(schema.get("type"), "object")
        self.assertEqual(schema.get("actorOutputSchemaVersion"), 1)
        self.assertIn("dataset", schema["properties"])
        self.assertIn("summary", schema["properties"])
        self.assertIn("report", schema["properties"])

    def test_dataset_schema_views_reference_declared_fields(self) -> None:
        schema = json.loads((ACTOR_DIR / "dataset_schema.json").read_text(encoding="utf-8"))
        self.assertEqual(schema["actorSpecification"], 1)
        declared = set(schema["fields"]["properties"].keys())
        for view_name, view_def in schema["views"].items():
            for field_name in view_def["transformation"]["fields"]:
                self.assertIn(
                    field_name,
                    declared,
                    f"Dataset view {view_name!r} references undeclared field {field_name!r}",
                )

    def test_pay_per_event_plan_matches_billing_module(self) -> None:
        plan = json.loads((ACTOR_DIR / "pay_per_event_plan.json").read_text(encoding="utf-8"))
        self.assertEqual(plan["pricingModel"], "PAY_PER_EVENT")
        events_by_name = {ev["eventName"]: ev for ev in plan["events"]}
        self.assertEqual(set(events_by_name.keys()), set(PPE_EVENT_PRICES_MICRO_USD.keys()))
        for name, micro_usd in PPE_EVENT_PRICES_MICRO_USD.items():
            self.assertEqual(events_by_name[name]["priceMicroUsd"], micro_usd)
            self.assertAlmostEqual(
                events_by_name[name]["priceUsd"],
                micro_usd / MICRO_USD_PER_USD,
                places=6,
            )

    def test_dockerfile_and_requirements(self) -> None:
        dockerfile = (PROJECT_ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("FROM apify/actor-python:3.12", dockerfile)
        reqs = (PROJECT_ROOT / "requirements.txt").read_text(encoding="utf-8")
        self.assertIn("apify>=2.0.0,<5.0.0", reqs)

    def test_english_only_no_cjk_characters_in_package(self) -> None:
        for path in PROJECT_ROOT.rglob("*"):
            if path.is_dir() or "__pycache__" in path.parts:
                continue
            text = path.read_text(encoding="utf-8")
            for ch in text:
                code = ord(ch)
                self.assertFalse(
                    0x4E00 <= code <= 0x9FFF,
                    f"Unexpected CJK character {ch!r} in {path.relative_to(PROJECT_ROOT)}",
                )


if __name__ == "__main__":
    unittest.main()
