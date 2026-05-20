"""Pattern Analyzer — Pass 1: static pattern matching for known issues."""
import re
import logging
from dataclasses import dataclass, field
from typing import List

logger = logging.getLogger(__name__)


@dataclass
class Finding:
    severity: str
    category: str
    title: str
    description: str
    line_number: int = 0
    code_snippet: str = ""
    recommendation: str = ""


@dataclass
class PatternResult:
    findings: List[Finding] = field(default_factory=list)
    artifact_type: str = "unknown"
    features: dict = field(default_factory=dict)

    @property
    def risk_score(self) -> int:
        weights = {"critical": 10, "high": 7, "medium": 4, "low": 1, "informational": 0}
        score = sum(weights.get(f.severity, 0) for f in self.findings)
        return min(score, 100)


VULN_RULES = [
    {"category": "full-table-scan", "severity": "high", "title": "Full table scan detected", "desc": "Query lacks WHERE clause or uses non-indexed columns", "rec": "Add index or rewrite to use indexed columns"},
    {"category": "missing-index", "severity": "high", "title": "Missing index on join column", "desc": "JOIN performed on column without index", "rec": "CREATE INDEX on the join key"},
    {"category": "select-star", "severity": "low", "title": "SELECT * usage", "desc": "Returning all columns wastes I/O and prevents covering index", "rec": "Specify only required columns"},
    {"category": "n-plus-one", "severity": "high", "title": "N+1 query pattern", "desc": "Loop executes one query per row", "rec": "Use JOIN or batched IN clause"},
    {"category": "unused-index", "severity": "medium", "title": "Index not used by optimizer", "desc": "Function on indexed column prevents index usage", "rec": "Avoid wrapping indexed column in functions"},
    {"category": "cartesian-join", "severity": "critical", "title": "Cartesian product detected", "desc": "JOIN missing condition produces row explosion", "rec": "Add proper join predicate"},
    {"category": "subquery-in-loop", "severity": "high", "title": "Correlated subquery in loop", "desc": "Subquery executed per outer row", "rec": "Rewrite as derived table or LEFT JOIN"},
    {"category": "large-in-list", "severity": "medium", "title": "Large IN clause", "desc": "IN list with 1000+ values degrades planner", "rec": "Use temp table or batched query"},
    {"category": "implicit-cast", "severity": "medium", "title": "Implicit type conversion", "desc": "Column cast prevents index usage", "rec": "Match parameter types to column types"},
    {"category": "like-leading-wildcard", "severity": "medium", "title": "LIKE with leading wildcard", "desc": "%abc cannot use B-tree index", "rec": "Use full-text index or trigram index"}
]

REGEX_PATTERNS = {
    "full-table-scan": r"(?i)full[-_]table[-_]scan",
    "missing-index": r"(?i)missing[-_]index",
    "select-star": r"(?i)select[-_]star",
    "n-plus-one": r"(?i)n[-_]plus[-_]one",
    "unused-index": r"(?i)unused[-_]index",
    "cartesian-join": r"(?i)cartesian[-_]join",
    "subquery-in-loop": r"(?i)subquery[-_]in[-_]loop",
    "large-in-list": r"(?i)large[-_]in[-_]list",
    "implicit-cast": r"(?i)implicit[-_]cast",
    "like-leading-wildcard": r"(?i)like[-_]leading[-_]wildcard"
}


class PatternAnalyzer:
    """Pass 1 — static rule matching."""

    def analyze(self, source: str) -> PatternResult:
        logger.info("PatternAnalyzer: scanning %d bytes", len(source))
        result = PatternResult(artifact_type="SQL")
        for rule in VULN_RULES:
            cat = rule["category"]
            if cat in REGEX_PATTERNS and re.search(REGEX_PATTERNS[cat], source):
                result.findings.append(Finding(
                    severity=rule["severity"],
                    category=cat,
                    title=rule["title"],
                    description=rule["desc"],
                    recommendation=rule["rec"],
                ))
        # Generic heuristics — domain keywords
        heuristics = {
            "auth": (r"auth", "low", "Authentication-related code present"),
            "exec": (r"exec|eval", "medium", "Dynamic execution detected"),
            "shell": (r"system|popen|subprocess", "medium", "Shell invocation present"),
        }
        for key, (pat, sev, desc) in heuristics.items():
            if re.search(pat, source, re.IGNORECASE):
                result.features[key] = True
        logger.info("PatternAnalyzer: %d findings", len(result.findings))
        return result
