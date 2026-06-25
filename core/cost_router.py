from enum import Enum
from dataclasses import dataclass, field
import time

# --- Model Tiers ---
class ModelTier(Enum):
    SMALL = "small"       # cheap, fast, simple tasks
    MEDIUM = "medium"     # balanced
    FRONTIER = "frontier" # expensive, complex reasoning

# --- Model Registry ---
MODEL_REGISTRY = {
    ModelTier.SMALL: {
        "name": "claude-haiku-4-5",
        "cost_per_1k_tokens": 0.0008,
        "max_complexity": 0.4
    },
    ModelTier.MEDIUM: {
        "name": "claude-sonnet-4-6",
        "cost_per_1k_tokens": 0.003,
        "max_complexity": 0.75
    },
    ModelTier.FRONTIER: {
        "name": "claude-opus-4-6",
        "cost_per_1k_tokens": 0.015,
        "max_complexity": 1.0
    }
}

# --- Task Profile ---
@dataclass
class TaskProfile:
    task_id: str
    description: str
    complexity: float      # 0.0 to 1.0
    requires_reasoning: bool
    requires_creativity: bool
    estimated_tokens: int

# --- Routing Decision ---
@dataclass
class RoutingDecision:
    task_id: str
    model_tier: ModelTier
    model_name: str
    estimated_cost: float
    reason: str
    timestamp: float = field(default_factory=time.time)

# --- The Cost Router ---
class CostAwareRouter:
    def __init__(self):
        self.audit_log: list[dict] = []
        self.total_saved: float = 0.0
        self.total_spent: float = 0.0

    def route(self, profile: TaskProfile) -> RoutingDecision:
        tier, reason = self._pick_tier(profile)
        model = MODEL_REGISTRY[tier]
        cost = (profile.estimated_tokens / 1000) * model["cost_per_1k_tokens"]

        # Track savings vs always using frontier
        frontier_cost = (profile.estimated_tokens / 1000) * MODEL_REGISTRY[ModelTier.FRONTIER]["cost_per_1k_tokens"]
        self.total_saved += (frontier_cost - cost)
        self.total_spent += cost

        decision = RoutingDecision(
            task_id=profile.task_id,
            model_tier=tier,
            model_name=model["name"],
            estimated_cost=cost,
            reason=reason
        )

        self.audit_log.append({
            "task_id": profile.task_id,
            "complexity": profile.complexity,
            "model": model["name"],
            "cost": round(cost, 6),
            "saved_vs_frontier": round(frontier_cost - cost, 6),
            "reason": reason,
            "timestamp": decision.timestamp
        })

        return decision

    def _pick_tier(self, p: TaskProfile) -> tuple[ModelTier, str]:
        # Always frontier for high complexity + reasoning
        if p.complexity > 0.75 and p.requires_reasoning:
            return ModelTier.FRONTIER, "High complexity reasoning — frontier model required"

        # Frontier for creativity + high complexity
        if p.complexity > 0.75 and p.requires_creativity:
            return ModelTier.FRONTIER, "High complexity creative task — frontier model required"

        # Medium for moderate complexity or reasoning
        if p.complexity > 0.4 or p.requires_reasoning:
            return ModelTier.MEDIUM, "Moderate complexity — balanced model"

        # Small for simple tasks
        return ModelTier.SMALL, "Low complexity — cheap fast model"

    def savings_report(self) -> dict:
        return {
            "total_spent": round(self.total_spent, 6),
            "total_saved_vs_frontier": round(self.total_saved, 6),
            "savings_percent": round((self.total_saved / (self.total_saved + self.total_spent)) * 100, 1) if self.total_spent > 0 else 0
        }
