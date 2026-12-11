"""Finding type shared by the DMARC, SPF and DKIM checks."""

from __future__ import annotations

from dataclasses import dataclass

SEVERITIES = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITIES)}


def severity_at_least(severity: str, threshold: str) -> bool:
    return SEVERITY_RANK.get(severity, -1) >= SEVERITY_RANK.get(threshold, 0)


@dataclass(frozen=True)
class Finding:
    domain: str
    code: str
    severity: str
    title: str
    why: str
    evidence: str
    remediation: str = ""

    def to_dict(self) -> dict:
        return {
            "domain": self.domain,
            "code": self.code,
            "severity": self.severity,
            "title": self.title,
            "why": self.why,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }
