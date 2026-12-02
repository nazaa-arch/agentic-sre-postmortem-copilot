"""Blameless postmortem generator with strict Human-in-the-Loop (HITL) approval gate."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from enum import Enum

from .triage import TriageReport


class PostmortemStatus(str, Enum):
    DRAFT = "DRAFT"
    PENDING_REVIEW = "PENDING_REVIEW"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"


@dataclass
class PostmortemDraft:
    incident_id: str
    status: PostmortemStatus
    markdown: str
    requires_human_approval: bool = True
    approved_by: str = ""
    decision_note: str = ""
    decided_at: str = ""

    def to_dict(self) -> dict:
        data = asdict(self)
        data["status"] = self.status.value
        return data


def draft_postmortem(report: TriageReport) -> PostmortemDraft:
    timeline_md = "\n".join(f"- {item}" for item in report.timeline) or "- No correlated events"
    hypotheses_md = "\n".join(f"- {h}" for h in report.hypotheses)
    clusters_md = "\n".join(
        f"| {c.service} | {c.severity} | {c.count} | `{c.fingerprint}` |" for c in report.clusters
    ) or "| - | - | 0 | No error clusters |"

    md = f"""# Blameless Postmortem: {report.incident_id}

- **Primary Service:** {report.primary_service}
- **Severity:** {report.severity}
- **Approval State:** PENDING_REVIEW (Human sign-off required before publishing)

## 1. Executive Summary
Automated SRE triage correlated {len(report.clusters)} error cluster(s) and {len(report.anomalies)} metric anomaly/anomalies affecting `{report.primary_service}`.

## 2. Correlated Timeline
{timeline_md}

## 3. Top Error Clusters
| Service | Level | Count | Fingerprint |
| --- | --- | --- | --- |
{clusters_md}

## 4. Probable Root-Cause Hypotheses
{hypotheses_md}

## 5. Follow-up Action Items (Pending Human Confirmation)
- [ ] Verify root cause against deployment & config diff.
- [ ] Add regression alert or circuit-breaker threshold.
"""
    return PostmortemDraft(
        incident_id=report.incident_id,
        status=PostmortemStatus.PENDING_REVIEW,
        markdown=md,
    )


def approve_postmortem(draft: PostmortemDraft, reviewer: str, note: str = "LGTM") -> PostmortemDraft:
    if not reviewer.strip():
        raise ValueError("Human reviewer identifier is required for approval.")
    draft.status = PostmortemStatus.APPROVED
    draft.approved_by = reviewer.strip()
    draft.decision_note = note.strip()
    draft.decided_at = datetime.now(timezone.utc).isoformat()
    draft.markdown = draft.markdown.replace(
        "PENDING_REVIEW (Human sign-off required before publishing)",
        f"APPROVED by {draft.approved_by} ({draft.decided_at})",
    )
    return draft


def reject_postmortem(draft: PostmortemDraft, reviewer: str, reason: str) -> PostmortemDraft:
    if not reviewer.strip():
        raise ValueError("Human reviewer identifier is required for rejection.")
    draft.status = PostmortemStatus.REJECTED
    draft.approved_by = reviewer.strip()
    draft.decision_note = reason.strip()
    draft.decided_at = datetime.now(timezone.utc).isoformat()
    return draft
