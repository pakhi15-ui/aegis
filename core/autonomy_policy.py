from enum import Enum
from dataclasses import dataclass
from typing import Optional
import time

# --- Autonomy Levels ---
class AutonomyLevel(Enum):
    IN_LOOP = "in_loop"       # Human approves before action
    ON_LOOP = "on_loop"       # Agent acts, human notified
    OUT_LOOP = "out_loop"     # Agent acts fully autonomously

# --- Risk Tiers (matches governance_mesh.py) ---
class RiskTier(Enum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

# --- Task Assessment ---
@dataclass
class TaskAssessment:
    task_id: str
    description: str
    risk_tier: RiskTier
    confidence: float        # 0.0 to 1.0
    reversible: bool         # Can this action be undone?
    blast_radius: str        # "self", "team", "org", "external"

# --- Policy Decision ---
@dataclass
class PolicyDecision:
    task_id: str
    autonomy_level: AutonomyLevel
    reason: str
    requires_approval: bool
    timestamp: float = 0.0

    def __post_init__(self):
        self.timestamp = time.time()

# --- The Policy Engine ---
class AutonomyPolicyEngine:
    def __init__(self):
        self.audit_log: list[dict] = []

    def evaluate(self, assessment: TaskAssessment) -> PolicyDecision:
        level, reason = self._decide(assessment)

        decision = PolicyDecision(
            task_id=assessment.task_id,
            autonomy_level=level,
            reason=reason,
            requires_approval=(level == AutonomyLevel.IN_LOOP)
        )

        self.audit_log.append({
            "task_id": assessment.task_id,
            "risk_tier": assessment.risk_tier.name,
            "confidence": assessment.confidence,
            "reversible": assessment.reversible,
            "blast_radius": assessment.blast_radius,
            "decision": level.value,
            "reason": reason,
            "timestamp": decision.timestamp
        })

        return decision

    def _decide(self, a: TaskAssessment) -> tuple[AutonomyLevel, str]:
        # Hard block: critical risk always needs human
        if a.risk_tier == RiskTier.CRITICAL:
            return AutonomyLevel.IN_LOOP, "Critical risk — hard block, human approval required"

        # Hard block: irreversible + high risk
        if not a.reversible and a.risk_tier == RiskTier.HIGH:
            return AutonomyLevel.IN_LOOP, "Irreversible high-risk action — human approval required"

        # Hard block: affects external systems with low confidence
        if a.blast_radius == "external" and a.confidence < 0.7:
            return AutonomyLevel.IN_LOOP, "External blast radius with low confidence — human approval required"

        # Nudge: medium risk or low confidence
        if a.risk_tier == RiskTier.MEDIUM or a.confidence < 0.8:
            return AutonomyLevel.ON_LOOP, "Medium risk or uncertain — agent acts, human notified"

        # Full auto: low risk, high confidence, reversible
        if a.risk_tier == RiskTier.LOW and a.confidence >= 0.8 and a.reversible:
            return AutonomyLevel.OUT_LOOP, "Low risk, high confidence, reversible — fully autonomous"

        # Default: nudge
        return AutonomyLevel.ON_LOOP, "Default — agent acts, human notified"

    def get_audit_log(self) -> list[dict]:
        return self.audit_log
