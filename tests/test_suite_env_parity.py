"""Parity tests pinning cred_vault._parse_env_text to shared suite.env vectors."""

from __future__ import annotations

import json
from pathlib import Path

from agent_capability_broker.cred_vault import _parse_env_text


def test_parse_env_text_matches_shared_suite_env_vectors() -> None:
    """Verify exact parity with agent-notes suite_env._parse_env_file plus VAULT* filtering."""
    fixture = Path(__file__).parent / "fixtures" / "suite_env_vectors.json"
    cases = json.loads(fixture.read_text(encoding="utf-8"))["cases"]
    assert cases, "shared suite_env_vectors.json must not be empty"
    for case in cases:
        assert _parse_env_text(case["input"]) == case["expected_vault_only"], case["name"]
