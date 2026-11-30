"""Dockerfile parsing and lint rules for dockerfile-lint.

The module has no third-party dependencies.  It exposes a small, reusable API:

    document = parse_dockerfile(text, path="Dockerfile")
    findings = lint_document(document)

Instruction line numbers are 1-based and refer to the first physical line of a
logical instruction (including instructions joined by line continuations).
"""

from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass, replace
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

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
    "lint",
    "lint_document",
    "parse_dockerfile",
]

SEVERITIES: Tuple[str, ...] = ("info", "warning", "error")
SEVERITY_RANK: Dict[str, int] = {severity: rank for rank, severity in enumerate(SEVERITIES)}


@dataclass(frozen=True)
class Rule:
    """Metadata for a built-in lint rule."""

    id: str
    severity: str
    title: str


RULES: Tuple[Rule, ...] = (
    Rule("DL001", "warning", "FROM image is not pinned to an explicit tag"),
    Rule("DL002", "error", "Final stage runs as root"),
    Rule("DL003", "error", "Potential hardcoded secret in ENV or ARG"),
    Rule("DL004", "warning", "Use COPY instead of ADD for local files"),
    Rule("DL005", "info", "Consecutive RUN instructions can be combined"),
    Rule("DL006", "warning", "apt-get install should be minimal and clean package lists"),
    Rule("DL007", "warning", "pip install should use --no-cache-dir"),
    Rule("DL008", "warning", "WORKDIR should use an absolute path"),
    Rule("DL009", "error", "Do not pipe curl/wget output directly to a shell"),
    Rule("DL010", "error", "EXPOSE has an invalid port or protocol"),
    Rule("DL011", "info", "Final stage has no HEALTHCHECK"),
    Rule("DL012", "warning", "RUN should not use sudo"),
)
RULES_BY_ID: Dict[str, Rule] = {rule.id: rule for rule in RULES}


@dataclass(frozen=True)
class Finding:
    """A single lint finding."""

    rule_id: str
    severity: str
    message: str
    line: int
    file: str
    instruction: str = ""

    @property
    def rank(self) -> int:
        return SEVERITY_RANK[self.severity]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "file": self.file,
            "line": self.line,
            "rule_id": self.rule_id,
            "severity": self.severity,
            "message": self.message,
            "instruction": self.instruction,
        }


@dataclass(frozen=True)
class Instruction:
    """One logical Dockerfile instruction."""

    command: str
    args: str
    line: int
    stage: int = -1


@dataclass(frozen=True)
class Stage:
    """A FROM-delimited build stage."""

    index: int
    base_image: str
    alias: Optional[str]
    from_instruction: Instruction
    instructions: Tuple[Instruction, ...]


@dataclass(frozen=True)
class Dockerfile:
    """A parsed Dockerfile."""

    path: str
    instructions: Tuple[Instruction, ...]
    stages: Tuple[Stage, ...]
    escape: str = "\\"


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

_INSTRUCTION_RE = re.compile(r"^\s*([A-Za-z]+)(?:\s+(.*))?$", re.DOTALL)
_DIRECTIVE_RE = re.compile(r"^#\s*([A-Za-z][A-Za-z0-9_-]*)\s*=\s*(\S+)\s*$")
_SHELL_PIPE_RE = re.compile(
    r"\b(?:curl|wget)\b[^|;&\n]*(?<!\|)\|(?!\|)\s*"
    r"(?:(?:sudo|doas|env)(?:\s+-\S+)*\s+)*"
    r"(?:[\w./-]+/)*(?:ba)?sh\b",
    re.IGNORECASE,
)
_APT_INSTALL_RE = re.compile(r"\bapt-get\b[^;&|\n]*?\binstall\b", re.IGNORECASE)
_PIP_INSTALL_RE = re.compile(
    r"(?:\bpython(?:3(?:\.\d+)?)?\s+-m\s+)?\bpip(?:3(?:\.\d+)?)?\b[^;&|\n]*?\binstall\b",
    re.IGNORECASE,
)
_URL_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://", re.IGNORECASE)
_ARCHIVE_RE = re.compile(
    r"\.(?:tar(?:\.(?:gz|bz2|xz|zst))?|tgz|tbz2?|txz|tzst)$", re.IGNORECASE
)
_SECRET_KEY_RE = re.compile(
    r"(?:password|passwd|secret|token|api[_-]?key|private[_-]?key)", re.IGNORECASE
)
_SUDO_RE = re.compile(r"\bsudo\b", re.IGNORECASE)


def _detect_escape(lines: Sequence[str]) -> str:
    """Return the parser escape character, defaulting to backslash."""

    escape = "\\"
    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        if not line.startswith("#"):
            break
        match = _DIRECTIVE_RE.match(line)
        if match and match.group(1).lower() == "escape":
            value = match.group(2)
            if len(value) == 1:
                escape = value
    return escape


def _logical_lines(lines: Sequence[str], escape: str) -> Iterable[Tuple[int, str]]:
    """Yield ``(start_line, logical_text)`` pairs, joining continuations."""

    index = 0
    total = len(lines)
    while index < total:
        raw = lines[index]
        if not raw.strip() or raw.lstrip().startswith("#"):
            index += 1
            continue

        start_line = index + 1
        chunks: List[str] = []
        first = True

        while index < total:
            current = lines[index]
            if not first:
                stripped = current.strip()
                if not stripped or stripped.startswith("#"):
                    index += 1
                    continue
            first = False

            trimmed = current.rstrip()
            if trimmed.endswith(escape):
                chunks.append(trimmed[: -len(escape)])
                index += 1
                continue

            chunks.append(current)
            index += 1
            break

        logical = "".join(chunks)
        if logical.strip():
            yield start_line, logical


def _parse_from(args: str) -> Tuple[str, Optional[str]]:
    """Extract the base image and optional stage alias from FROM arguments."""

    tokens = args.split()
    while tokens and tokens[0].startswith("--"):
        tokens.pop(0)
    if not tokens:
        return "", None

    image = tokens[0]
    alias: Optional[str] = None
    if len(tokens) >= 3 and tokens[1].upper() == "AS":
        alias = tokens[2]
    return image, alias


def parse_dockerfile(text: str, path: str = "Dockerfile") -> Dockerfile:
    """Parse Dockerfile source into instructions and build stages."""

    if text.startswith("\ufeff"):
        text = text[1:]

    lines = text.splitlines()
    escape = _detect_escape(lines)

    parsed: List[Instruction] = []
    for line_number, logical in _logical_lines(lines, escape):
        match = _INSTRUCTION_RE.match(logical)
        if not match:
            continue
        command = match.group(1).upper()
        args = (match.group(2) or "").strip()
        parsed.append(Instruction(command=command, args=args, line=line_number))

    instructions: List[Instruction] = []
    stages: List[Stage] = []
    current_index: Optional[int] = None
    current_base = ""
    current_alias: Optional[str] = None
    current_from: Optional[Instruction] = None
    current_body: List[Instruction] = []

    def finish_stage() -> None:
        nonlocal current_index, current_base, current_alias, current_from, current_body
        if current_index is None or current_from is None:
            return
        stages.append(
            Stage(
                index=current_index,
                base_image=current_base,
                alias=current_alias,
                from_instruction=current_from,
                instructions=tuple(current_body),
            )
        )

    for instruction in parsed:
        if instruction.command == "FROM":
            finish_stage()
            current_index = len(stages)
            current_base, current_alias = _parse_from(instruction.args)
            current_from = replace(instruction, stage=current_index)
            current_body = []
            instructions.append(current_from)
            continue

        stage_index = current_index if current_index is not None else -1
        staged = replace(instruction, stage=stage_index)
        instructions.append(staged)
        if current_index is not None:
            current_body.append(staged)

    finish_stage()
    return Dockerfile(
        path=path,
        instructions=tuple(instructions),
        stages=tuple(stages),
        escape=escape,
    )


# ---------------------------------------------------------------------------
# Helpers shared by rules
# ---------------------------------------------------------------------------


def _split_words(text: str) -> List[str]:
    """Split Dockerfile-style arguments while tolerating malformed quoting."""

    try:
        lexer = shlex.shlex(text, posix=True)
        lexer.whitespace_split = True
        lexer.commenters = ""
        return list(lexer)
    except ValueError:
        return text.split()


def _assignments(instruction: Instruction) -> List[Tuple[str, str]]:
    """Return key/value pairs for an ENV or ARG instruction."""

    tokens = _split_words(instruction.args)
    if not tokens:
        return []

    if "=" not in tokens[0]:
        # Legacy ENV form: ENV KEY value with spaces.
        if len(tokens) == 1:
            return [(tokens[0], "")]
        return [(tokens[0], " ".join(tokens[1:]))]

    pairs: List[Tuple[str, str]] = []
    for token in tokens:
        if "=" in token:
            key, value = token.split("=", 1)
            pairs.append((key, value))
    return pairs


def _docker_args(args: str) -> List[str]:
    """Parse ADD/COPY arguments, including Docker's JSON array form."""

    text = args.strip()
    option_match = re.match(r"^(?:--\S+\s+)*", text)
    option_prefix = option_match.group(0) if option_match else ""
    rest = text[len(option_prefix) :].strip()

    if rest.startswith("["):
        try:
            value = json.loads(rest)
            if isinstance(value, list) and all(isinstance(item, str) for item in value):
                return list(value)
        except json.JSONDecodeError:
            pass

    tokens = _split_words(text)
    while tokens and tokens[0].startswith("--"):
        tokens.pop(0)
    return tokens


def _is_plain_local_source(source: str) -> bool:
    """Whether an ADD source is a local non-archive file or directory."""

    if _URL_RE.match(source):
        return False
    if _ARCHIVE_RE.search(source):
        return False
    return True


def _workdir_path(args: str) -> str:
    """Extract WORKDIR's path without losing Windows backslashes to shlex."""

    value = args.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value.split(None, 1)[0] if value else ""


def _is_absolute_workdir(path: str) -> bool:
    if path.startswith("/"):
        return True
    if re.match(r"^[A-Za-z]:[\\/]", path):
        return True
    return path.startswith("\\\\")  # Windows UNC path


def _finding(
    document: Dockerfile,
    rule_id: str,
    line: int,
    message: str,
    instruction: str = "",
) -> Finding:
    rule = RULES_BY_ID[rule_id]
    return Finding(
        rule_id=rule.id,
        severity=rule.severity,
        message=message,
        line=line,
        file=document.path,
        instruction=instruction,
    )


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------


def _rule_dl001(document: Dockerfile) -> List[Finding]:
    findings: List[Finding] = []
    aliases: Set[str] = set()

    for stage in document.stages:
        image = stage.base_image.strip()
        lowered = image.lower()

        if (
            lowered
            and lowered != "scratch"
            and lowered not in aliases
            and "@" not in image
        ):
            last_component = image.rsplit("/", 1)[-1]
            tag: Optional[str] = None
            if ":" in last_component:
                tag = last_component.rsplit(":", 1)[1]

            if not tag:
                findings.append(
                    _finding(
                        document,
                        "DL001",
                        stage.from_instruction.line,
                        f"FROM image '{image}' has no tag; pin a version tag or digest",
                        "FROM",
                    )
                )
            elif tag.lower() == "latest":
                findings.append(
                    _finding(
                        document,
                        "DL001",
                        stage.from_instruction.line,
                        f"FROM image '{image}' uses the mutable ':latest' tag",
                        "FROM",
                    )
                )

        if stage.alias:
            aliases.add(stage.alias.lower())

    return findings


def _rule_dl002(document: Dockerfile) -> List[Finding]:
    if not document.stages:
        return []

    final_stage = document.stages[-1]
    users = [
        instruction
        for instruction in final_stage.instructions
        if instruction.command == "USER"
    ]

    if not users:
        return [
            _finding(
                document,
                "DL002",
                final_stage.from_instruction.line,
                "Final stage has no USER; the container runs as root by default",
                "FROM",
            )
        ]

    last_user = users[-1]
    tokens = _split_words(last_user.args)
    identity = tokens[0].split(":", 1)[0] if tokens else ""
    if not identity or identity in ("root", "0"):
        return [
            _finding(
                document,
                "DL002",
                last_user.line,
                "Final stage runs as root; create and use a non-root USER",
                "USER",
            )
        ]
    return []


def _rule_dl003(document: Dockerfile) -> List[Finding]:
    findings: List[Finding] = []
    for instruction in document.instructions:
        if instruction.command not in ("ENV", "ARG"):
            continue
        for key, value in _assignments(instruction):
            if _SECRET_KEY_RE.search(key) and value.strip():
                findings.append(
                    _finding(
                        document,
                        "DL003",
                        instruction.line,
                        f"{instruction.command} may contain a hardcoded secret in '{key}'",
                        instruction.command,
                    )
                )
    return findings


def _rule_dl004(document: Dockerfile) -> List[Finding]:
    findings: List[Finding] = []
    for instruction in document.instructions:
        if instruction.command != "ADD":
            continue
        parts = _docker_args(instruction.args)
        if len(parts) < 2:
            continue
        sources = parts[:-1]
        if any(_is_plain_local_source(source) for source in sources):
            findings.append(
                _finding(
                    document,
                    "DL004",
                    instruction.line,
                    "ADD is used for local files; prefer COPY unless extracting an archive",
                    "ADD",
                )
            )
    return findings


def _rule_dl005(document: Dockerfile) -> List[Finding]:
    findings: List[Finding] = []
    for stage in document.stages:
        body = stage.instructions
        index = 0
        while index < len(body):
            if body[index].command != "RUN":
                index += 1
                continue

            end = index
            while end + 1 < len(body) and body[end + 1].command == "RUN":
                end += 1

            if end > index:
                count = end - index + 1
                findings.append(
                    _finding(
                        document,
                        "DL005",
                        body[index + 1].line,
                        f"{count} consecutive RUN instructions can be combined into one layer",
                        "RUN",
                    )
                )
            index = end + 1
    return findings


def _rule_dl006(document: Dockerfile) -> List[Finding]:
    findings: List[Finding] = []
    for instruction in document.instructions:
        if instruction.command != "RUN" or not _APT_INSTALL_RE.search(instruction.args):
            continue

        lowered = instruction.args.lower()
        has_recommends_flag = "--no-install-recommends" in lowered
        has_list_cleanup = bool(
            re.search(
                r"\b(?:rm|find)\b[^;&|\n]*?/var/lib/apt/lists",
                instruction.args,
                re.IGNORECASE,
            )
        )
        if has_recommends_flag and has_list_cleanup:
            continue

        missing: List[str] = []
        if not has_recommends_flag:
            missing.append("--no-install-recommends")
        if not has_list_cleanup:
            missing.append("cleaning /var/lib/apt/lists")
        findings.append(
            _finding(
                document,
                "DL006",
                instruction.line,
                "apt-get install is missing " + " and ".join(missing),
                "RUN",
            )
        )
    return findings


def _rule_dl007(document: Dockerfile) -> List[Finding]:
    findings: List[Finding] = []
    for instruction in document.instructions:
        if instruction.command != "RUN" or not _PIP_INSTALL_RE.search(instruction.args):
            continue
        if "--no-cache-dir" in instruction.args.lower():
            continue
        findings.append(
            _finding(
                document,
                "DL007",
                instruction.line,
                "pip install should use --no-cache-dir to avoid caching downloaded packages",
                "RUN",
            )
        )
    return findings


def _rule_dl008(document: Dockerfile) -> List[Finding]:
    findings: List[Finding] = []
    for instruction in document.instructions:
        if instruction.command != "WORKDIR":
            continue
        path = _workdir_path(instruction.args)
        if not _is_absolute_workdir(path):
            findings.append(
                _finding(
                    document,
                    "DL008",
                    instruction.line,
                    f"WORKDIR '{path}' is relative; use an absolute path",
                    "WORKDIR",
                )
            )
    return findings


def _rule_dl009(document: Dockerfile) -> List[Finding]:
    findings: List[Finding] = []
    for instruction in document.instructions:
        if instruction.command == "RUN" and _SHELL_PIPE_RE.search(instruction.args):
            findings.append(
                _finding(
                    document,
                    "DL009",
                    instruction.line,
                    "curl/wget output is piped directly to a shell; download and verify first",
                    "RUN",
                )
            )
    return findings


def _rule_dl010(document: Dockerfile) -> List[Finding]:
    findings: List[Finding] = []
    valid_protocols = {"tcp", "udp"}

    for instruction in document.instructions:
        if instruction.command != "EXPOSE":
            continue

        tokens = _split_words(instruction.args)
        invalid: List[str] = []
        if not tokens:
            invalid.append("<missing port>")

        for token in tokens:
            if "$" in token:
                continue

            port_text, separator, protocol = token.partition("/")
            valid_port = port_text.isdigit() and 1 <= int(port_text) <= 65535
            valid_protocol = not separator or protocol.lower() in valid_protocols
            if not valid_port or not valid_protocol:
                invalid.append(token)

        if invalid:
            findings.append(
                _finding(
                    document,
                    "DL010",
                    instruction.line,
                    "Invalid EXPOSE value(s): "
                    + ", ".join(invalid)
                    + "; expected PORT[/tcp|/udp] with PORT in 1-65535",
                    "EXPOSE",
                )
            )
    return findings


def _rule_dl011(document: Dockerfile) -> List[Finding]:
    if not document.stages:
        return []

    final_stage = document.stages[-1]
    if any(
        instruction.command == "HEALTHCHECK"
        for instruction in final_stage.instructions
    ):
        return []

    return [
        _finding(
            document,
            "DL011",
            final_stage.from_instruction.line,
            "Final stage has no HEALTHCHECK instruction",
            "FROM",
        )
    ]


def _rule_dl012(document: Dockerfile) -> List[Finding]:
    findings: List[Finding] = []
    for instruction in document.instructions:
        if instruction.command == "RUN" and _SUDO_RE.search(instruction.args):
            findings.append(
                _finding(
                    document,
                    "DL012",
                    instruction.line,
                    "sudo is used inside RUN; build stages already run as root",
                    "RUN",
                )
            )
    return findings


_RULE_FUNCTIONS = (
    _rule_dl001,
    _rule_dl002,
    _rule_dl003,
    _rule_dl004,
    _rule_dl005,
    _rule_dl006,
    _rule_dl007,
    _rule_dl008,
    _rule_dl009,
    _rule_dl010,
    _rule_dl011,
    _rule_dl012,
)


# ---------------------------------------------------------------------------
# Public lint API
# ---------------------------------------------------------------------------


def lint_document(
    document: Dockerfile,
    ignore: Iterable[str] = (),
    min_severity: Optional[str] = None,
) -> List[Finding]:
    """Lint a parsed Dockerfile and return findings sorted by line and rule."""

    if min_severity is not None and min_severity not in SEVERITY_RANK:
        raise ValueError(f"unknown severity: {min_severity}")

    if isinstance(ignore, str):
        ignored = {
            item.strip().upper()
            for item in re.split(r"[,\s]+", ignore)
            if item.strip()
        }
    else:
        ignored = {str(item).strip().upper() for item in ignore if str(item).strip()}

    findings: List[Finding] = []
    for rule_function in _RULE_FUNCTIONS:
        findings.extend(rule_function(document))

    findings = [finding for finding in findings if finding.rule_id not in ignored]
    if min_severity is not None:
        minimum = SEVERITY_RANK[min_severity]
        findings = [finding for finding in findings if finding.rank >= minimum]

    findings.sort(key=lambda finding: (finding.line, finding.rule_id, finding.message))
    return findings


def lint(
    text: str,
    path: str = "Dockerfile",
    ignore: Iterable[str] = (),
    min_severity: Optional[str] = None,
) -> List[Finding]:
    """Parse and lint Dockerfile source text."""

    return lint_document(
        parse_dockerfile(text, path=path),
        ignore=ignore,
        min_severity=min_severity,
    )
