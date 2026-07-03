"""Normalized finding schema.

Every static-analysis tool (semgrep, phpcs, plugin-check, ...) produces output
in its own format. The :class:`Finding` dataclass is the single normalized
schema that the rest of the pipeline — deduplication, LLM review, report
generation, and the Finding DB — operates on.

The schema mirrors section 5.6 of the design document.
"""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Impact of a finding. Ordered from most to least severe."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        """Numeric rank for sorting (higher = more severe)."""
        order = {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }
        return order[self]


class Confidence(str, Enum):
    """How sure we are the finding is a true positive."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Category(str, Enum):
    """Vulnerability classes prioritized in section 9 of the design doc."""

    MISSING_AUTHORIZATION = "Missing Authorization"
    CSRF = "CSRF"
    REFLECTED_XSS = "Reflected XSS"
    STORED_XSS = "Stored XSS"
    SQL_INJECTION = "SQL Injection"
    ARBITRARY_FILE_UPLOAD = "Arbitrary File Upload"
    PATH_TRAVERSAL = "Path Traversal"
    LOCAL_FILE_INCLUSION = "Local File Inclusion"
    SSRF = "SSRF"
    COMMAND_INJECTION = "Command Injection"
    CODE_INJECTION = "Code Injection"
    OPEN_REDIRECT = "Open Redirect"
    XXE = "XML External Entity (XXE)"
    VARIABLE_OVERWRITE = "PHP Variable Overwrite"
    UNSAFE_DESERIALIZATION = "Unsafe Deserialization"
    INFO_DISCLOSURE = "Sensitive Information Disclosure"
    ARBITRARY_OPTION_UPDATE = "Arbitrary Option Update"
    OTHER = "Other"

    @classmethod
    def from_any(cls, value: str | None) -> "Category":
        """Best-effort mapping from a free-form string to a Category."""
        if not value:
            return cls.OTHER
        normalized = value.strip().lower()
        for member in cls:
            if member.value.lower() == normalized:
                return member
        # Loose keyword mapping for tool metadata / rule tags.
        keywords = {
            "xss": cls.REFLECTED_XSS,
            "echoed": cls.REFLECTED_XSS,  # semgrep p/php echoed-request
            "printed": cls.REFLECTED_XSS,  # semgrep p/php printed-request
            "sql": cls.SQL_INJECTION,
            "sqli": cls.SQL_INJECTION,
            "csrf": cls.CSRF,
            "nonce": cls.CSRF,
            "auth": cls.MISSING_AUTHORIZATION,
            "capability": cls.MISSING_AUTHORIZATION,
            "ssrf": cls.SSRF,
            "command": cls.COMMAND_INJECTION,
            "rce": cls.COMMAND_INJECTION,
            "shell": cls.COMMAND_INJECTION,
            "code injection": cls.CODE_INJECTION,
            "eval": cls.CODE_INJECTION,
            "redirect": cls.OPEN_REDIRECT,
            "xxe": cls.XXE,
            "external entity": cls.XXE,
            "variable overwrite": cls.VARIABLE_OVERWRITE,
            "extract": cls.VARIABLE_OVERWRITE,
            "traversal": cls.PATH_TRAVERSAL,
            "filename": cls.PATH_TRAVERSAL,  # semgrep p/php tainted-filename
            "lfi": cls.LOCAL_FILE_INCLUSION,
            "unserialize": cls.UNSAFE_DESERIALIZATION,
            "deserial": cls.UNSAFE_DESERIALIZATION,
            "upload": cls.ARBITRARY_FILE_UPLOAD,
            "option": cls.ARBITRARY_OPTION_UPDATE,
            "phpinfo": cls.INFO_DISCLOSURE,
        }
        for key, member in keywords.items():
            if key in normalized:
                return member
        return cls.OTHER


class ToolName(str, Enum):
    """Static-analysis tools that can produce findings."""

    SEMGREP = "semgrep"
    PHPCS_WPCS = "phpcs-wpcs"
    PHPCS_SECURITY = "phpcs-security"
    PLUGIN_CHECK = "plugin-check"
    PSALM = "psalm"
    WP_CONTEXT = "wp-context"  # findings derived from WordPress entrypoint analysis
    LLM = "llm"


@dataclass
class Location:
    """Where in the source a finding is anchored."""

    file: str
    line: int
    end_line: int | None = None
    column: int | None = None
    snippet: str | None = None


@dataclass
class Finding:
    """A single normalized security finding.

    ``id`` is a stable content hash so the same issue reported by re-running a
    scan (or by two tools) can be deduplicated deterministically.
    """

    rule_id: str
    title: str
    category: Category
    severity: Severity
    confidence: Confidence
    location: Location
    tool: ToolName
    message: str = ""

    # WordPress dataflow context (populated by the WP context layer / LLM).
    entrypoint: str | None = None
    source: str | None = None
    sink: str | None = None
    guards: list[str] = field(default_factory=list)
    sanitizers: list[str] = field(default_factory=list)

    # Mappings and evidence.
    cwe: str | None = None
    owasp: str | None = None
    raw_evidence: dict[str, Any] = field(default_factory=dict)

    # Structured LLM review result (design section 6.4), populated in Phase 4.
    review: dict[str, Any] | None = None

    id: str = ""
    created_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def __post_init__(self) -> None:
        if not self.id:
            self.id = self.fingerprint()

    def fingerprint(self) -> str:
        """Deterministic id from rule + location, used for deduplication."""
        basis = "|".join(
            [
                self.rule_id,
                self.location.file,
                str(self.location.line),
                self.tool.value,
            ]
        )
        digest = hashlib.sha1(basis.encode("utf-8")).hexdigest()[:12]
        return f"FIND-{digest}"

    # ---- (de)serialization ------------------------------------------------

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        # Convert enums to their string values for JSON friendliness.
        data["category"] = self.category.value
        data["severity"] = self.severity.value
        data["confidence"] = self.confidence.value
        data["tool"] = self.tool.value
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Finding":
        loc = data["location"]
        location = Location(
            file=loc["file"],
            line=loc["line"],
            end_line=loc.get("end_line"),
            column=loc.get("column"),
            snippet=loc.get("snippet"),
        )
        return cls(
            rule_id=data["rule_id"],
            title=data["title"],
            category=Category.from_any(data.get("category")),
            severity=Severity(data["severity"]),
            confidence=Confidence(data["confidence"]),
            location=location,
            tool=ToolName(data["tool"]),
            message=data.get("message", ""),
            entrypoint=data.get("entrypoint"),
            source=data.get("source"),
            sink=data.get("sink"),
            guards=data.get("guards", []),
            sanitizers=data.get("sanitizers", []),
            cwe=data.get("cwe"),
            owasp=data.get("owasp"),
            raw_evidence=data.get("raw_evidence", {}),
            review=data.get("review"),
            id=data.get("id", ""),
            created_at=data.get("created_at")
            or datetime.now(timezone.utc).isoformat(),
        )
