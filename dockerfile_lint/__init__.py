"""Zero-dependency Dockerfile linter."""

from .core import (
    RULES,
    RULES_BY_ID,
    SEVERITIES,
    SEVERITY_RANK,
    Dockerfile,
    Finding,
    Instruction,
    Rule,
    Stage,
    lint,
    lint_document,
    parse_dockerfile,
)

__version__ = "0.1.0"

__all__ = [
    "Dockerfile",
    "Finding",
    "Instruction",
    "RULES",
    "RULES_BY_ID",
    "Rule",
    "SEVERITIES",
    "SEVERITY_RANK",
    "Stage",
    "__version__",
    "lint",
    "lint_document",
    "parse_dockerfile",
]
