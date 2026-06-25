from dataclasses import dataclass, field
from typing import Optional
import time
import json

# --- Event Types ---
EVENT_TYPES = [
    "capability_grant",
    "capability_denial",
    "autonomy_decision",
    "model_routing",
    "human_override",
    "task_complete",
    "task_failed"
]

# --- Single Audit Event ---
@dataclass
class AuditEvent:
    event_id: str
    event_type: str
    agent_id: str
    task_id: str
    details: dict
    timestamp: float = field(default_factory=time.time)

# --- The Observability Layer ---
class ObservabilityLayer:
    def __init__(self):
        self.events: list[AuditEvent] = []
        self._counter = 0

    def _next_id(self) -> str:
        self._counter += 1
        return f"evt_{self._counter:04d}"

    def log(self, event_type: str, agent_id: str, task_id: str, details: dict) -> AuditEvent:
        if event_type not in EVENT_TYPES:
            raise ValueError(f"Unknown event type: {event_type}")

        event = AuditEvent(
            event_id=self._next_id(),
            event_type=event_type,
            agent_id=agent_id,
            task_id=task_id,
            details=details
        )
        self.events.append(event)
        return event

    def get_by_task(self, task_id: str) -> list[AuditEvent]:
        return [e for e in self.events if e.task_id == task_id]

    def get_by_agent(self, agent_id: str) -> list[AuditEvent]:
        return [e for e in self.events if e.agent_id == agent_id]

    def get_by_type(self, event_type: str) -> list[AuditEvent]:
        return [e for e in self.events if e.event_type == event_type]

    def summary(self) -> dict:
        total = len(self.events)
        by_type = {}
        for e in self.events:
            by_type[e.event_type] = by_type.get(e.event_type, 0) + 1

        blocked = by_type.get("capability_denial", 0) + sum(
            1 for e in self.events
            if e.event_type == "autonomy_decision"
            and e.details.get("autonomy_level") == "in_loop"
        )

        return {
            "total_events": total,
            "by_type": by_type,
            "blocked_actions": blocked,
            "agents_active": len(set(e.agent_id for e in self.events)),
            "tasks_tracked": len(set(e.task_id for e in self.events))
        }

    def print_dashboard(self):
        s = self.summary()
        print("=" * 50)
        print("   AEGIS OBSERVABILITY DASHBOARD")
        print("=" * 50)
        print(f"  Total Events    : {s['total_events']}")
        print(f"  Agents Active   : {s['agents_active']}")
        print(f"  Tasks Tracked   : {s['tasks_tracked']}")
        print(f"  Blocked Actions : {s['blocked_actions']}")
        print("-" * 50)
        print("  Events by Type:")
        for k, v in s["by_type"].items():
            print(f"    {k:<25} {v}")
        print("=" * 50)

    def export_json(self, path: str):
        with open(path, "w") as f:
            json.dump([
                {
                    "event_id": e.event_id,
                    "event_type": e.event_type,
                    "agent_id": e.agent_id,
                    "task_id": e.task_id,
                    "details": e.details,
                    "timestamp": e.timestamp
                }
                for e in self.events
            ], f, indent=2)
        print(f"Audit log exported to {path}")
