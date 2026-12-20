"""Small shared constants and helpers for VPI models."""
from __future__ import annotations

VPI_VERSION = "1.0.0"
ENGINE_NAMES = {
    "A": "Authorization Drift Intelligence",
    "B": "Parser and Resource Complexity Intelligence",
    "C": "Content and Trust-Boundary Intelligence",
    "D": "Protocol and Canonicalization Intelligence",
    "E": "Business Logic and Concurrency Intelligence",
    "F": "Patch Regression Intelligence",
}
ENGINE_PREFIX = {"A": "authz.", "B": "resource.", "C": "content.", "D": "protocol.", "E": "logic.", "F": "patch."}
SEVERITIES = ("critical", "high", "medium", "low", "info")
CONFIDENCES = ("high", "medium", "low")
EVIDENCE_LEVELS = ("confirmed_vulnerability", "research_hypothesis", "potential_pattern")
PATTERN_EVIDENCE_LEVELS = {"A": "potential_pattern", "B": "potential_pattern", "C": "potential_pattern",
                           "D": "potential_pattern", "E": "potential_pattern", "F": "research_hypothesis"}
STATUSES = ("discovered", "normalized", "grouped", "proposed", "validated", "pending_review", "published", "rejected", "needs_revision", "error")
