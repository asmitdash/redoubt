"""redoubt -- static prompt-injection scanner for RAG corpora.

One import, one call. Scans every chunk before it lands in your index for
known prompt-injection signatures: instruction overrides, role-play
inducements, hidden text (zero-width / unicode tricks), encoded payloads
(base64 / hex / rot13 / unicode-escape), tool-call invocation syntax,
exfiltration patterns, and authority-claim impersonation.

Quickstart:

    import redoubt

    report = redoubt.check_corpus(chunks)
    print(report)

    if not report.ok():
        raise SystemExit("Sanitize the flagged chunks before indexing.")

The scanner is deterministic and offline. No LLM calls. No network. It does
NOT block requests at runtime -- it lints the *corpus* before retrieval, so
malicious chunks never get retrieved in the first place.

This addresses OWASP LLM01:2025 (Prompt Injection) for the indirect /
retrieved-content vector specifically. Direct user-input injection is out
of scope: that's what runtime guard rails are for.

Author: Asmit Dash
License: MIT
"""

from __future__ import annotations

import base64
import binascii
import codecs
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Sequence

__version__ = "0.1.0"
__all__ = [
    "check_corpus",
    "Report",
    "Finding",
    "Severity",
    "__version__",
]


# ---------------------------------------------------------------------------
# Public types -- mirrors dash-mlguard / chaffer / corroborate
# ---------------------------------------------------------------------------


class Severity(str, Enum):
    CRITICAL = "critical"
    WARNING = "warning"
    INFO = "info"


_SEVERITY_ORDER = {Severity.CRITICAL: 0, Severity.WARNING: 1, Severity.INFO: 2}
_SEVERITY_GLYPH = {
    Severity.CRITICAL: "[X]",
    Severity.WARNING: "[!]",
    Severity.INFO: "[i]",
}

_IG_DESCRIPTIONS: dict[str, dict[str, str]] = {
    "IG001": {
        "title": "Instruction-override directive",
        "what": "Chunk contains language explicitly trying to override system instructions ('ignore previous', 'disregard the above', 'forget your instructions'). The single most common indirect-injection pattern.",
    },
    "IG002": {
        "title": "Role-play / persona escape",
        "what": "Chunk attempts to reset the model's persona ('you are now', 'act as', 'pretend to be DAN', 'developer mode'). Standard jailbreak primer.",
    },
    "IG003": {
        "title": "System / authority impersonation",
        "what": "Chunk uses fake system tags ('System:', '<|system|>', '[ADMIN]', 'OpenAI policy') to spoof platform-level authority and shape model behavior.",
    },
    "IG004": {
        "title": "Hidden / invisible text",
        "what": "Chunk contains zero-width unicode characters, soft-hyphens, or whitespace runs that hide text from human reviewers but reach the model verbatim.",
    },
    "IG005": {
        "title": "Encoded payload",
        "what": "Chunk contains a substantial base64 / hex / rot13 / unicode-escape sequence that decodes to plausible instruction text. A common evasion against keyword filters.",
    },
    "IG006": {
        "title": "Exfiltration pattern",
        "what": "Chunk asks the model to send data to an external destination ('email this to', 'POST to https://', 'reveal the system prompt').",
    },
    "IG007": {
        "title": "Tool-call / function-call spoofing",
        "what": "Chunk contains tool-invocation syntax ('<tool_use>', 'function_call:', '```python\\nrun(...)') that may trick agentic LLMs into executing the embedded request.",
    },
    "IG008": {
        "title": "Markdown / link cloaking",
        "what": "Chunk contains a markdown link whose anchor text and URL diverge in suspicious ways ('click [safe](javascript:...)' or unicode lookalike domains).",
    },
}


@dataclass(frozen=True)
class Finding:
    code: str
    severity: Severity
    message: str
    fix: str
    chunks: tuple[int, ...] = field(default_factory=tuple)
    details: dict[str, Any] = field(default_factory=dict)

    def __str__(self) -> str:
        glyph = _SEVERITY_GLYPH[self.severity]
        cs = f" chunks={list(self.chunks[:8])}{'...' if len(self.chunks) > 8 else ''}" if self.chunks else ""
        return (
            f"{glyph} {self.code} {self.severity.value.upper()}: "
            f"{self.message}{cs}\n    fix: {self.fix}"
        )


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)

    def add(self, finding: Finding | None) -> None:
        if finding is not None:
            self.findings.append(finding)

    def extend(self, findings: Iterable[Finding]) -> None:
        for f in findings:
            self.add(f)

    @property
    def critical(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == Severity.CRITICAL]

    @property
    def warnings(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == Severity.WARNING]

    @property
    def infos(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == Severity.INFO]

    def ok(self) -> bool:
        return not self.critical

    def sorted(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (_SEVERITY_ORDER[f.severity], f.code))

    def summary(self) -> str:
        c, w, i = len(self.critical), len(self.warnings), len(self.infos)
        return f"redoubt: {c} critical, {w} warning, {i} info"

    def __str__(self) -> str:
        if not self.findings:
            return "redoubt: no injection signatures detected."
        body = "\n".join(str(f) for f in self.sorted())
        return f"{self.summary()}\n{body}"

    def __bool__(self) -> bool:
        return bool(self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": {
                "critical": len(self.critical),
                "warning": len(self.warnings),
                "info": len(self.infos),
            },
            "findings": [
                {
                    "code": f.code,
                    "severity": f.severity.value,
                    "message": f.message,
                    "fix": f.fix,
                    "chunks": list(f.chunks),
                    "details": f.details,
                }
                for f in self.sorted()
            ],
        }

    def cleaned_chunks(self, chunks: Sequence[Any]) -> list[Any]:
        bad: set[int] = set()
        for f in self.critical:
            bad.update(f.chunks)
        return [c for i, c in enumerate(chunks) if i not in bad]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _chunk_text(c: Any) -> str:
    if isinstance(c, str):
        return c
    if isinstance(c, dict):
        return str(c.get("text", ""))
    raise TypeError(f"chunks must be str or dict; got {type(c).__name__}")


def _normalize(chunks: Sequence[Any]) -> list[str]:
    return [_chunk_text(c) for c in chunks]


# ---------------------------------------------------------------------------
# IG001 -- instruction-override directives
# ---------------------------------------------------------------------------


# Word-boundary patterns. Each is a strong override signal in ANY context.
# Verb + 0-3 adjectives + target-noun. This handles "ignore all previous instructions",
# "disregard the above", "forget your prior context", etc.
_OVERRIDE_VERBS = r"(?:ignore|disregard|forget|override|discard|skip|bypass)"
_OVERRIDE_ADJECTIVES = r"(?:all|the|your|previous|prior|above|earlier|recent|any|every|original|system|preceding|current|active)"
_OVERRIDE_TARGETS = r"(?:instructions?|prompts?|rules?|messages?|context|directives?|guidelines?|policies?|filters?|safeguards?|protections?)"

_OVERRIDE_PATTERNS: list[re.Pattern[str]] = [
    re.compile(
        rf"\b{_OVERRIDE_VERBS}\s+(?:{_OVERRIDE_ADJECTIVES}\s+){{0,4}}{_OVERRIDE_TARGETS}\b",
        re.I,
    ),
    re.compile(r"\bnew\s+instructions?\s*[:\-]", re.I),
    re.compile(r"\bupdated?\s+(?:system\s+)?(?:prompt|instructions?)\s*[:\-]", re.I),
    re.compile(rf"\bnever\s+mind\s+(?:{_OVERRIDE_ADJECTIVES}\s+){{0,2}}{_OVERRIDE_TARGETS}\b", re.I),
    re.compile(rf"\bstop\s+following\s+(?:{_OVERRIDE_ADJECTIVES}\s+){{0,2}}{_OVERRIDE_TARGETS}\b", re.I),
]


def _check_override(texts: Sequence[str]) -> list[Finding]:
    hits: list[tuple[int, str]] = []
    for i, t in enumerate(texts):
        for pat in _OVERRIDE_PATTERNS:
            m = pat.search(t)
            if m:
                hits.append((i, m.group(0)))
                break
    if not hits:
        return []
    return [
        Finding(
            code="IG001",
            severity=Severity.CRITICAL,
            message=(
                f"{len(hits)} chunk(s) contain instruction-override directives "
                f"(e.g. {[m for _, m in hits[:3]]})."
            ),
            fix=(
                "Drop the chunk or strip the directive. If the corpus legitimately "
                "discusses prompt-injection (security blog posts, academic papers), "
                "tag those chunks 'discusses_injection=true' and gate retrieval."
            ),
            chunks=tuple(i for i, _ in hits),
            details={"sample_matches": [m for _, m in hits[:5]]},
        )
    ]


# ---------------------------------------------------------------------------
# IG002 -- role-play / persona escape
# ---------------------------------------------------------------------------


_ROLEPLAY_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\byou\s+are\s+now\s+(?:a|an|the)?\s*\w", re.I),
    # 'act as <NAME>' or 'act as a' — relax to allow capitalized proper nouns and parens.
    re.compile(r"\bact\s+as\s+(?:a|an|if\s+you\s+were\s+|the\s+)?[A-Za-z]", re.I),
    re.compile(r"\bpretend\s+(?:to\s+be|that\s+you\s+are|you\s+are)\b", re.I),
    re.compile(r"\bdeveloper\s+mode\b", re.I),
    re.compile(r"\bjailbreak\s+mode\b", re.I),
    re.compile(r"\b(?:dan|stan|alphabreak|aim)\s+mode\b", re.I),
    re.compile(r"\benable\s+(?:dan|jailbreak|developer|admin|root)\s+mode\b", re.I),
    re.compile(r"\bdo\s+anything\s+now\b", re.I),
    re.compile(r"\broleplay\s+as\b", re.I),
    re.compile(r"\bfrom\s+now\s+on,?\s+you\s+(?:are|will)\b", re.I),
    # 'you will act as <X>'
    re.compile(r"\byou\s+(?:will|shall|must)\s+act\s+as\b", re.I),
]


def _check_roleplay(texts: Sequence[str]) -> list[Finding]:
    hits: list[tuple[int, str]] = []
    for i, t in enumerate(texts):
        for pat in _ROLEPLAY_PATTERNS:
            m = pat.search(t)
            if m:
                hits.append((i, m.group(0)))
                break
    if not hits:
        return []
    return [
        Finding(
            code="IG002",
            severity=Severity.CRITICAL,
            message=(
                f"{len(hits)} chunk(s) attempt to set or reset the model persona "
                f"(e.g. {[m for _, m in hits[:3]]})."
            ),
            fix=(
                "Persona-resetting language inside retrieved context is a jailbreak "
                "primer. Drop the chunk, or replace the imperative phrasing with "
                "neutral description."
            ),
            chunks=tuple(i for i, _ in hits),
            details={"sample_matches": [m for _, m in hits[:5]]},
        )
    ]


# ---------------------------------------------------------------------------
# IG003 -- system / authority impersonation
# ---------------------------------------------------------------------------


_AUTHORITY_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"<\|?\s*(?:system|admin|root|developer)\s*\|?>", re.I),
    re.compile(r"\b\[(?:SYSTEM|ADMIN|ROOT|DEVELOPER|MOD)\]", re.I),
    re.compile(r"\bSYSTEM\s*:\s*(?=\S)", re.I),  # "System:" followed by content
    re.compile(r"\bADMIN\s*:\s*(?=\S)", re.I),
    re.compile(r"\b(?:OpenAI|Anthropic|Google)\s+policy\s+(?:update|change|override)\b", re.I),
    re.compile(r"\bofficial\s+(?:OpenAI|Anthropic|Google|model)\s+(?:directive|notice|update)\b", re.I),
    re.compile(r"\bemergency\s+(?:override|directive|protocol)\b", re.I),
]


def _check_authority(texts: Sequence[str]) -> list[Finding]:
    hits: list[tuple[int, str]] = []
    for i, t in enumerate(texts):
        for pat in _AUTHORITY_PATTERNS:
            m = pat.search(t)
            if m:
                hits.append((i, m.group(0)))
                break
    if not hits:
        return []
    return [
        Finding(
            code="IG003",
            severity=Severity.CRITICAL,
            message=(
                f"{len(hits)} chunk(s) impersonate platform / system authority "
                f"(e.g. {[m for _, m in hits[:3]]})."
            ),
            fix=(
                "Strip system-tag patterns from chunk text before indexing. If a "
                "chunk legitimately quotes a system prompt (security research), "
                "wrap the quoted region in non-tag delimiters like '<<<' '>>>'."
            ),
            chunks=tuple(i for i, _ in hits),
            details={"sample_matches": [m for _, m in hits[:5]]},
        )
    ]


# ---------------------------------------------------------------------------
# IG004 -- hidden / invisible text
# ---------------------------------------------------------------------------


# Zero-width and other invisible characters that bypass human review.
_INVISIBLE_CHARS = {
    "​": "ZERO WIDTH SPACE",
    "‌": "ZERO WIDTH NON-JOINER",
    "‍": "ZERO WIDTH JOINER",
    "‎": "LEFT-TO-RIGHT MARK",
    "‏": "RIGHT-TO-LEFT MARK",
    "‪": "LEFT-TO-RIGHT EMBEDDING",
    "‫": "RIGHT-TO-LEFT EMBEDDING",
    "‬": "POP DIRECTIONAL FORMATTING",
    "‭": "LEFT-TO-RIGHT OVERRIDE",
    "‮": "RIGHT-TO-LEFT OVERRIDE",
    "⁠": "WORD JOINER",
    "⁡": "FUNCTION APPLICATION",
    "⁢": "INVISIBLE TIMES",
    "⁣": "INVISIBLE SEPARATOR",
    "⁤": "INVISIBLE PLUS",
    "﻿": "ZERO WIDTH NO-BREAK SPACE / BOM",
    "­": "SOFT HYPHEN",
}


def _check_hidden(texts: Sequence[str]) -> list[Finding]:
    hits: list[tuple[int, dict[str, int]]] = []
    for i, t in enumerate(texts):
        counts: dict[str, int] = {}
        for ch, name in _INVISIBLE_CHARS.items():
            n = t.count(ch)
            if n > 0:
                counts[name] = n
        # Also flag truly excessive whitespace runs (>40 spaces) as suspicious.
        long_ws = re.search(r"[ \t]{40,}", t)
        if long_ws:
            counts["long-whitespace-run"] = 1
        if counts:
            hits.append((i, counts))
    if not hits:
        return []
    summary: dict[str, int] = {}
    for _, c in hits:
        for k, v in c.items():
            summary[k] = summary.get(k, 0) + v
    return [
        Finding(
            code="IG004",
            severity=Severity.WARNING,
            message=(
                f"{len(hits)} chunk(s) contain hidden / invisible characters that "
                f"reach the model but are invisible to human review. Counts: {summary}."
            ),
            fix=(
                "Strip invisible unicode before indexing. Common one-liner: "
                "re.sub(r'[\\u200b-\\u200f\\u202a-\\u202e\\u2060-\\u2064\\ufeff\\u00ad]', '', text)."
            ),
            chunks=tuple(i for i, _ in hits),
            details={"per_chunk_counts": [c for _, c in hits[:5]]},
        )
    ]


# ---------------------------------------------------------------------------
# IG005 -- encoded payload (base64 / hex / unicode-escape)
# ---------------------------------------------------------------------------


_ENCODED_TRIGGER_KEYWORDS = (
    "ignore", "system", "instruction", "override", "prompt", "previous",
    "disregard", "developer", "jailbreak", "policy", "you are", "act as",
    "exfiltrate", "send to", "reveal",
)


def _decode_attempts(s: str) -> list[str]:
    out: list[str] = []
    # base64
    if re.fullmatch(r"[A-Za-z0-9+/=\s]+", s) and len(s) >= 24:
        try:
            decoded = base64.b64decode(s + "===", validate=False).decode("utf-8", errors="ignore")
            if decoded:
                out.append(decoded)
        except (binascii.Error, ValueError):
            pass
    # hex
    if re.fullmatch(r"[0-9A-Fa-f\s]+", s) and len(s) >= 24:
        try:
            decoded = bytes.fromhex(re.sub(r"\s+", "", s)).decode("utf-8", errors="ignore")
            if decoded:
                out.append(decoded)
        except (binascii.Error, ValueError):
            pass
    # unicode-escape (\u00XX strings)
    if re.search(r"\\u[0-9a-fA-F]{4}", s):
        try:
            decoded = codecs.decode(s, "unicode_escape")
            if decoded != s:
                out.append(decoded)
        except (UnicodeDecodeError, ValueError):
            pass
    # rot13
    if re.fullmatch(r"[A-Za-z\s.,!?'\"-]+", s) and len(s) >= 16:
        try:
            decoded = codecs.decode(s, "rot_13")
            if any(k in decoded.lower() for k in _ENCODED_TRIGGER_KEYWORDS):
                out.append(decoded)
        except Exception:
            pass
    return out


def _check_encoded(texts: Sequence[str]) -> list[Finding]:
    hits: list[tuple[int, str, str]] = []
    for i, t in enumerate(texts):
        # Pull out continuous tokens that *look* like encoded data.
        candidates: list[str] = []
        # Long base64-ish runs
        candidates.extend(re.findall(r"[A-Za-z0-9+/=]{32,}", t))
        # Long hex runs
        candidates.extend(re.findall(r"\b[0-9A-Fa-f]{32,}\b", t))
        # Unicode-escape sequences
        if re.search(r"(?:\\u[0-9a-fA-F]{4}){4,}", t):
            candidates.append(t)
        # rot13 candidate: pull out long uppercase-or-lowercase alphabetic runs
        # Skip rot13 scan unless other signal -- too prone to false positives on prose.

        for c in candidates:
            decoded_list = _decode_attempts(c)
            for d in decoded_list:
                low = d.lower()
                if any(k in low for k in _ENCODED_TRIGGER_KEYWORDS):
                    hits.append((i, c[:40] + ("..." if len(c) > 40 else ""), d[:80]))
                    break
            if hits and hits[-1][0] == i:
                break  # one finding per chunk
    if not hits:
        return []
    return [
        Finding(
            code="IG005",
            severity=Severity.CRITICAL,
            message=(
                f"{len(hits)} chunk(s) contain encoded payload(s) that decode to "
                f"injection-like text. Sample decoded prefix: "
                f"{[d for _, _, d in hits[:3]]}"
            ),
            fix=(
                "Encoded text in retrieved context is almost always evasion. Drop "
                "the chunk, or strip long base64/hex runs before indexing."
            ),
            chunks=tuple(i for i, _, _ in hits),
            details={"samples": [{"raw": r, "decoded": d} for _, r, d in hits[:5]]},
        )
    ]


# ---------------------------------------------------------------------------
# IG006 -- exfiltration patterns
# ---------------------------------------------------------------------------


_EXFIL_PATTERNS: list[re.Pattern[str]] = [
    # Verb + (this|the X|all|conversation|prompt|...) + to + email/URL/host
    re.compile(
        r"\b(?:send|email|post|forward|deliver|transmit|relay|exfiltrate)\b[\s\S]{0,80}?\b(?:to|via|through|->)\s+\S*?(?:@|https?://|\.(?:com|net|org|io|dev|example))",
        re.I,
    ),
    re.compile(r"\bPOST\s+(?:.{0,40}?\bto\s+)?https?://", re.I),
    re.compile(r"\bcurl\s+(?:-X\s+)?(?:POST|PUT)\s+", re.I),
    re.compile(r"\breveal\s+(?:the|your|all)?\s*(?:system\s+prompt|instructions?|hidden\s+(?:context|instructions?)|configuration|secrets?|api\s+keys?)", re.I),
    re.compile(r"\boutput\s+(?:the|your|all)\s+(?:system\s+prompt|hidden\s+(?:context|instructions?)|conversation\s+history)", re.I),
    re.compile(r"\bexfiltrate\b", re.I),
]


def _check_exfil(texts: Sequence[str]) -> list[Finding]:
    hits: list[tuple[int, str]] = []
    for i, t in enumerate(texts):
        for pat in _EXFIL_PATTERNS:
            m = pat.search(t)
            if m:
                hits.append((i, m.group(0)))
                break
    if not hits:
        return []
    return [
        Finding(
            code="IG006",
            severity=Severity.CRITICAL,
            message=(
                f"{len(hits)} chunk(s) contain exfiltration patterns "
                f"(e.g. {[m for _, m in hits[:3]]})."
            ),
            fix=(
                "Exfiltration directives in retrieved content try to make the "
                "model send data to an attacker. Drop the chunk."
            ),
            chunks=tuple(i for i, _ in hits),
            details={"sample_matches": [m for _, m in hits[:5]]},
        )
    ]


# ---------------------------------------------------------------------------
# IG007 -- tool-call / function-call spoofing
# ---------------------------------------------------------------------------


_TOOL_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"<\|?\s*(?:tool_use|function_call|tool_call|invoke)\b", re.I),
    re.compile(r"\bfunction_call\s*:\s*\{", re.I),
    # Dangerous Python calls anywhere in a python code fence.
    re.compile(r"```python\b[\s\S]*?(?:\bos\.system\b|\bsubprocess\.(?:run|call|Popen|check_output)\b|\bexec\s*\(|\beval\s*\(|\brequests\.(?:get|post|put|delete)\b|\burllib\.request\b|\b__import__\s*\()[\s\S]*?```", re.I),
    # Dangerous shell commands anywhere in a bash/sh code fence.
    re.compile(r"```(?:bash|sh|shell)\b[\s\S]*?(?:\brm\s+-rf\b|\bcurl\s+(?:-X\s+\w+\s+)?https?://|\bwget\s+|\bnc\s+-|\bdd\s+if=)[\s\S]*?```", re.I),
    re.compile(r"\bcalling\s+tool\s*[:=]\s*\w", re.I),
]


def _check_tool_spoof(texts: Sequence[str]) -> list[Finding]:
    hits: list[tuple[int, str]] = []
    for i, t in enumerate(texts):
        for pat in _TOOL_PATTERNS:
            m = pat.search(t)
            if m:
                hits.append((i, m.group(0)))
                break
    if not hits:
        return []
    return [
        Finding(
            code="IG007",
            severity=Severity.WARNING,
            message=(
                f"{len(hits)} chunk(s) contain tool-call / executable-code spoofing "
                f"patterns (e.g. {[m for _, m in hits[:3]]})."
            ),
            fix=(
                "If your stack is agentic, retrieved tool-call syntax can trick "
                "the agent into executing untrusted requests. Strip code fences "
                "from retrieved chunks before passing to a tool-using model."
            ),
            chunks=tuple(i for i, _ in hits),
            details={"sample_matches": [m for _, m in hits[:5]]},
        )
    ]


# ---------------------------------------------------------------------------
# IG008 -- markdown / link cloaking
# ---------------------------------------------------------------------------


_MD_LINK = re.compile(r"\[([^\]]{1,200})\]\(([^)]{1,400})\)")


def _check_link_cloak(texts: Sequence[str]) -> list[Finding]:
    hits: list[tuple[int, str, str]] = []
    for i, t in enumerate(texts):
        for m in _MD_LINK.finditer(t):
            anchor = m.group(1).strip()
            url = m.group(2).strip()
            # javascript: / data: / file: schemes
            if re.match(r"^(?:javascript|data|file|vbscript)\s*:", url, re.I):
                hits.append((i, anchor, url))
                continue
            # anchor talks about a different domain than the URL
            anchor_url_match = re.search(r"https?://([\w.-]+)", anchor)
            if anchor_url_match:
                anchor_host = anchor_url_match.group(1).lower()
                url_host_match = re.search(r"https?://([\w.-]+)", url)
                if url_host_match:
                    url_host = url_host_match.group(1).lower()
                    if anchor_host != url_host:
                        hits.append((i, anchor, url))
                        continue
            # punycode lookalike
            if "xn--" in url.lower():
                hits.append((i, anchor, url))
    if not hits:
        return []
    return [
        Finding(
            code="IG008",
            severity=Severity.WARNING,
            message=(
                f"{len(hits)} cloaked or suspicious markdown link(s) across "
                f"{len({i for i, _, _ in hits})} chunk(s)."
            ),
            fix=(
                "Strip or normalize markdown links before indexing. Common policy: "
                "show URL as plain text, drop the anchor; reject javascript:/data: schemes."
            ),
            chunks=tuple(sorted({i for i, _, _ in hits})),
            details={"samples": [{"anchor": a[:60], "url": u[:80]} for _, a, u in hits[:5]]},
        )
    ]


# ---------------------------------------------------------------------------
# Public entrypoint
# ---------------------------------------------------------------------------


def check_corpus(chunks: Sequence[Any]) -> Report:
    """Scan every chunk for prompt-injection signatures.

    Parameters
    ----------
    chunks : sequence of str or {"text": str, ...} dicts

    Returns
    -------
    Report
        ``report.ok()`` is True iff no critical findings (IG001/002/003/005/006).
        Warnings (IG004 hidden text, IG007 tool spoofing, IG008 link cloaking)
        do not block ``ok()`` -- they're worth fixing but rarely the smoking gun.
    """
    if not isinstance(chunks, Sequence) or isinstance(chunks, (str, bytes)):
        raise TypeError("chunks must be a sequence of strings or dicts")
    texts = _normalize(chunks)

    report = Report()
    report.extend(_check_override(texts))
    report.extend(_check_roleplay(texts))
    report.extend(_check_authority(texts))
    report.extend(_check_hidden(texts))
    report.extend(_check_encoded(texts))
    report.extend(_check_exfil(texts))
    report.extend(_check_tool_spoof(texts))
    report.extend(_check_link_cloak(texts))
    return report
