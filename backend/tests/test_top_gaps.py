"""Unit tests for top_control_gaps ranking (pure data layer, no DB)."""

from collectors.report_utils import (
    FRAMEWORK_CONTAINMENT,
    FRAMEWORK_FALLBACK_EXPOSURE_INR,
    FRAMEWORK_OWNER,
    FRAMEWORK_PENALTY_TIER,
    SEVERITY_WEIGHT,
    USD_TO_INR,
    top_control_gaps,
)


def _violation(framework="SOC2", severity="high", rule="CC6.1", resource="arn:aws:iam::1:user/alice"):
    return {
        "compliance_framework": framework,
        "violation_type": rule,
        "severity": severity,
        "resource_id": resource,
    }


def test_isolated_critical_exposure_does_not_score_zero():
    result = top_control_gaps([_violation(severity="critical")], paths=[], entities=[])
    assert len(result["gaps"]) == 1
    gap = result["gaps"][0]
    assert gap["blast_radius"] == 1  # 1 resource + 0 paths, floored at 1
    assert gap["score"] == SEVERITY_WEIGHT["critical"] * 1 * FRAMEWORK_PENALTY_TIER["SOC2"]
    assert gap["score"] > 0
    assert result["empty"] is False


def test_empty_scan_returns_honest_empty_state():
    result = top_control_gaps([], [], [])
    assert result == {
        "gaps": [],
        "empty": True,
        "message": "No control gaps detected for this scan",
    }


def test_reuses_framework_owner_impact_and_containment():
    result = top_control_gaps([_violation(framework="DPDP", rule="Sec 8(4)")])
    gap = result["gaps"][0]
    assert gap["owner"] == FRAMEWORK_OWNER["DPDP"]
    assert FRAMEWORK_CONTAINMENT["DPDP"] in gap["containment"]
    assert "Immediate target: alice." in gap["containment"]


def test_exposure_uses_estimated_cost_impact_in_inr():
    path = {
        "path_nodes": {"nodes": ["arn:aws:iam::1:user/alice"]},
        "estimated_cost_impact": 1000.0,
    }
    gap = top_control_gaps([_violation()], paths=[path])["gaps"][0]
    assert gap["exposure_basis"] == "attack_paths"
    assert gap["exposure_inr"] == round(1000.0 * USD_TO_INR)


def test_exposure_falls_back_to_cost_breakdown():
    path = {
        "path_nodes": {"nodes": ["arn:aws:iam::1:user/alice"]},
        "cost_breakdown": {"total_estimated_breach_cost_usd": 500.0},
    }
    gap = top_control_gaps([_violation()], paths=[path])["gaps"][0]
    assert gap["exposure_basis"] == "attack_paths"
    assert gap["exposure_inr"] == round(500.0 * USD_TO_INR)


def test_exposure_falls_back_to_framework_tier_when_cost_fields_missing():
    path = {"path_nodes": {"nodes": ["arn:aws:iam::1:user/alice"]}}
    gap = top_control_gaps([_violation(framework="RBI")], paths=[path])["gaps"][0]
    assert gap["exposure_basis"] == "framework_tier"
    assert gap["exposure_inr"] == FRAMEWORK_FALLBACK_EXPOSURE_INR["RBI"]


def test_ranks_top_five_and_caps_limit():
    violations = [
        _violation(framework="SOC2", severity="low", rule=f"CC6.{i}", resource=f"arn:aws:iam::1:user/u{i}")
        for i in range(7)
    ]
    result = top_control_gaps(violations, limit=5)
    assert len(result["gaps"]) == 5
    scores = [g["score"] for g in result["gaps"]]
    assert scores == sorted(scores, reverse=True)
