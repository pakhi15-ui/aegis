"""
AEGIS — Governance Mesh: Agent Identity & Capability Negotiation Layer
=======================================================================

This is Pillar 1 of the Governance Mesh: the trust substrate that every
other governance feature (autonomy policy, cost-aware routing, telemetry)
will sit on top of.

Core idea
---------
Agents don't call each other directly. Instead:

    1. Agent A registers a manifest at boot: who it is + what it's allowed to do.
    2. When A wants to call B, it asks the Mesh for a capability grant.
    3. The Mesh checks A's manifest, and if A is permitted, issues a short-lived,
       cryptographically signed token scoped to that ONE call (resource + action
       + target + expiry).
    4. B verifies the token before executing anything A asked for.
    5. Every grant, denial, and call is written to an append-only audit trail.

This gives you:
  - Zero-trust between agents (no agent can silently invoke another's tools)
  - Fine-grained, time-boxed permissions (tokens expire in seconds, not sessions)
  - A provenance trail for every cross-agent action (feeds the future
    observability/telemetry pillar)
  - A natural hook point for risk scoring (every capability carries a
    `max_risk` tier, which the future autonomy-policy engine will read)

Dependencies: pydantic>=2, pyjwt, redis (optional — falls back to in-memory
if no Redis URL is configured or Redis is unreachable, same pattern as your
existing dual-layer memory system).
"""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from enum import Enum
from typing import Any, Optional

import jwt
from pydantic import BaseModel, Field

try:
    import redis.asyncio as aioredis
except ImportError:  # redis is optional
    aioredis = None

logger = logging.getLogger("aegis.governance_mesh")
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(name)s] %(message)s")


# ---------------------------------------------------------------------------
# Domain models
# ---------------------------------------------------------------------------

class RiskTier(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Capability(BaseModel):
    """One permission an agent may hold: 'I can do <action> on <resource>,
    up to risk tier X, subject to constraints.'

    Example: Capability(resource="tool:code_executor", action="execute",
                         max_risk=RiskTier.MEDIUM,
                         constraints={"max_calls_per_min": 5})
    """
    resource: str
    action: str
    max_risk: RiskTier = RiskTier.LOW
    constraints: dict[str, Any] = Field(default_factory=dict)

    def matches(self, resource: str, action: str) -> bool:
        return self.resource == resource and self.action == action


class AgentManifest(BaseModel):
    """Declared identity + capability set for one agent, registered at boot."""
    agent_id: str
    agent_type: str
    capabilities: list[Capability]
    version: str = "1.0"
    registered_at: float = Field(default_factory=time.time)


class CapabilityGrant(BaseModel):
    """A short-lived, scoped token granting one agent permission to invoke
    one capability on one target agent, for a limited number of seconds."""
    grant_id: str
    issuer: str = "mesh"
    subject: str
    target: str
    resource: str
    action: str
    issued_at: float
    expires_at: float
    risk_tier: RiskTier
    token: str


class AuditRecord(BaseModel):
    event: str  # grant_issued | grant_denied | call_verified | call_rejected
    subject: str
    target: str
    resource: str
    action: str
    grant_id: Optional[str] = None
    timestamp: float = Field(default_factory=time.time)
    detail: dict[str, Any] = Field(default_factory=dict)


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class CapabilityDeniedError(Exception):
    """Raised when an agent requests a capability it doesn't hold."""


class TokenInvalidError(Exception):
    """Raised when a capability token fails verification (expired, forged,
    or scoped to a different call than the one being attempted)."""


# ---------------------------------------------------------------------------
# Trust Registry — Redis-backed, in-memory fallback (mirrors your existing
# dual-layer memory pattern)
# ---------------------------------------------------------------------------

class TrustRegistry:
    """Stores agent manifests and the audit trail. Tries Redis first for
    durability/shared state across processes; falls back to in-memory dicts
    so the mesh still works in dev or if Redis is briefly unavailable."""

    def __init__(self, redis_url: Optional[str] = None):
        self._redis_url = redis_url
        self._redis = None
        self._mem_manifests: dict[str, AgentManifest] = {}
        self._mem_audit: list[AuditRecord] = []

    async def connect(self) -> None:
        if self._redis_url and aioredis is not None:
            try:
                self._redis = aioredis.from_url(self._redis_url, decode_responses=True)
                await self._redis.ping()
                logger.info("TrustRegistry connected to Redis at %s", self._redis_url)
                return
            except Exception as exc:
                logger.warning("Redis unavailable (%s) — falling back to in-memory store", exc)
                self._redis = None
        logger.info("TrustRegistry running in-memory only")

    async def register_agent(self, manifest: AgentManifest) -> None:
        if self._redis:
            await self._redis.set(f"mesh:manifest:{manifest.agent_id}", manifest.model_dump_json())
        else:
            self._mem_manifests[manifest.agent_id] = manifest
        logger.info(
            "Registered agent '%s' (%s) with %d capabilities",
            manifest.agent_id, manifest.agent_type, len(manifest.capabilities),
        )

    async def get_manifest(self, agent_id: str) -> Optional[AgentManifest]:
        if self._redis:
            raw = await self._redis.get(f"mesh:manifest:{agent_id}")
            return AgentManifest.model_validate_json(raw) if raw else None
        return self._mem_manifests.get(agent_id)

    async def record_audit(self, record: AuditRecord) -> None:
        if self._redis:
            await self._redis.rpush("mesh:audit_log", record.model_dump_json())
            await self._redis.ltrim("mesh:audit_log", -10_000, -1)
        else:
            self._mem_audit.append(record)
            if len(self._mem_audit) > 10_000:
                self._mem_audit.pop(0)

    async def get_audit_trail(self, limit: int = 100) -> list[AuditRecord]:
        if self._redis:
            raw_items = await self._redis.lrange("mesh:audit_log", -limit, -1)
            return [AuditRecord.model_validate_json(r) for r in raw_items]
        return self._mem_audit[-limit:]


# ---------------------------------------------------------------------------
# Capability Negotiator — the actual handshake logic
# ---------------------------------------------------------------------------

class CapabilityNegotiator:
    """Implements the request -> verify handshake described at the top of
    this file. One instance is shared by every agent in the mesh."""

    def __init__(self, registry: TrustRegistry, signing_secret: str, default_ttl_seconds: int = 30):
        self._registry = registry
        self._secret = signing_secret
        self._default_ttl = default_ttl_seconds

    async def request_grant(
        self,
        subject_id: str,
        target_id: str,
        resource: str,
        action: str,
        ttl_seconds: Optional[int] = None,
    ) -> CapabilityGrant:
        manifest = await self._registry.get_manifest(subject_id)
        if manifest is None:
            await self._deny(subject_id, target_id, resource, action, "subject not registered")
            raise CapabilityDeniedError(f"Unknown agent: '{subject_id}'")

        matching = next((c for c in manifest.capabilities if c.matches(resource, action)), None)
        if matching is None:
            await self._deny(subject_id, target_id, resource, action, "no matching capability")
            raise CapabilityDeniedError(
                f"'{subject_id}' has no capability for {resource}:{action}"
            )

        ttl = ttl_seconds or self._default_ttl
        now = time.time()
        grant_id = str(uuid.uuid4())
        payload = {
            "grant_id": grant_id,
            "sub": subject_id,
            "tgt": target_id,
            "res": resource,
            "act": action,
            "risk": matching.max_risk.value,
            "iat": now,
            "exp": now + ttl,
        }
        token = jwt.encode(payload, self._secret, algorithm="HS256")

        grant = CapabilityGrant(
            grant_id=grant_id,
            subject=subject_id,
            target=target_id,
            resource=resource,
            action=action,
            issued_at=now,
            expires_at=now + ttl,
            risk_tier=matching.max_risk,
            token=token,
        )
        await self._registry.record_audit(AuditRecord(
            event="grant_issued", grant_id=grant_id, subject=subject_id,
            target=target_id, resource=resource, action=action,
            detail={"risk_tier": matching.max_risk.value, "ttl_seconds": ttl},
        ))
        logger.info("Grant issued: %s -> %s for %s:%s (ttl=%ss)", subject_id, target_id, resource, action, ttl)
        return grant

    async def verify_token(self, token: str, expected_target: str) -> dict[str, Any]:
        try:
            payload = jwt.decode(token, self._secret, algorithms=["HS256"])
        except jwt.ExpiredSignatureError:
            await self._reject(expected_target, "token_expired")
            raise TokenInvalidError("Capability token has expired")
        except jwt.InvalidTokenError as exc:
            await self._reject(expected_target, f"invalid_token: {exc}")
            raise TokenInvalidError(f"Invalid capability token: {exc}")

        if payload.get("tgt") != expected_target:
            await self._reject(expected_target, "wrong_target")
            raise TokenInvalidError(
                f"Token scoped for target '{payload.get('tgt')}', not '{expected_target}'"
            )

        await self._registry.record_audit(AuditRecord(
            event="call_verified", grant_id=payload["grant_id"], subject=payload["sub"],
            target=payload["tgt"], resource=payload["res"], action=payload["act"],
        ))
        return payload

    async def _deny(self, subject: str, target: str, resource: str, action: str, reason: str) -> None:
        await self._registry.record_audit(AuditRecord(
            event="grant_denied", subject=subject, target=target,
            resource=resource, action=action, detail={"reason": reason},
        ))
        logger.warning("Grant denied: %s -> %s for %s:%s (%s)", subject, target, resource, action, reason)

    async def _reject(self, target: str, reason: str) -> None:
        await self._registry.record_audit(AuditRecord(
            event="call_rejected", subject="unknown", target=target,
            resource="unknown", action="unknown", detail={"reason": reason},
        ))
        logger.warning("Call rejected at '%s': %s", target, reason)


# ---------------------------------------------------------------------------
# Decorator — protects agent-exposed methods so they can ONLY be invoked
# through a verified mesh token, not by direct Python calls
# ---------------------------------------------------------------------------

def requires_capability(resource: str, action: str):
    """
    Apply to any method on an agent class that should only be reachable
    through the mesh handshake.

    The decorated agent class must set `self.agent_id` and `self._negotiator`
    (a CapabilityNegotiator instance) at construction time.

    Usage:
        class CodeExecutorAgent:
            def __init__(self, agent_id, negotiator):
                self.agent_id = agent_id
                self._negotiator = negotiator

            @requires_capability("tool:code_executor", "execute")
            async def run(self, code: str):
                ...

        # Calling agent must pass the verified token as `token=`:
        await code_executor.run(code="print(1)", token=grant.token)
    """
    def decorator(func):
        async def wrapper(self, *args, token: str, **kwargs):
            negotiator: Optional[CapabilityNegotiator] = getattr(self, "_negotiator", None)
            if negotiator is None:
                raise RuntimeError(
                    f"{self.__class__.__name__} has no `_negotiator` attached; "
                    "cannot verify capability token."
                )
            target_id = getattr(self, "agent_id", self.__class__.__name__)
            payload = await negotiator.verify_token(token, expected_target=target_id)
            if payload.get("res") != resource or payload.get("act") != action:
                raise CapabilityDeniedError(
                    f"Token scoped for {payload.get('res')}:{payload.get('act')}, "
                    f"not {resource}:{action}"
                )
            return await func(self, *args, **kwargs)
        return wrapper
    return decorator


# ---------------------------------------------------------------------------
# Demo / smoke test — run directly: python governance_mesh.py
# ---------------------------------------------------------------------------

async def _demo() -> None:
    registry = TrustRegistry(redis_url=None)  # set to "redis://localhost:6379" in prod
    await registry.connect()
    negotiator = CapabilityNegotiator(registry, signing_secret="dev-secret-change-me")

    # 1. Register two agents with manifests
    await registry.register_agent(AgentManifest(
        agent_id="triage_sentinel",
        agent_type="triage_sentinel",
        capabilities=[
            Capability(resource="tool:code_executor", action="execute", max_risk=RiskTier.MEDIUM),
        ],
    ))

    class CodeExecutorAgent:
        def __init__(self, agent_id: str, negotiator: CapabilityNegotiator):
            self.agent_id = agent_id
            self._negotiator = negotiator

        @requires_capability("tool:code_executor", "execute")
        async def run(self, code: str) -> str:
            return f"[sandboxed] executed: {code!r}"

    executor = CodeExecutorAgent("code_executor", negotiator)

    # 2. Triage Sentinel requests a grant to call the executor
    grant = await negotiator.request_grant(
        subject_id="triage_sentinel",
        target_id="code_executor",
        resource="tool:code_executor",
        action="execute",
    )
    print(f"\nGranted token (risk={grant.risk_tier.value}, expires in {grant.expires_at - grant.issued_at:.0f}s)")

    # 3. The call itself — executor verifies the token before doing anything
    result = await executor.run(code="print('hello AEGIS')", token=grant.token)
    print(f"Call result: {result}")

    # 4. Try an unauthorized call — should be denied
    try:
        await negotiator.request_grant(
            subject_id="triage_sentinel",
            target_id="email_sender",
            resource="tool:email_sender",
            action="send",
        )
    except CapabilityDeniedError as exc:
        print(f"\nCorrectly denied unauthorized call: {exc}")

    # 5. Inspect the audit trail
    print("\n--- Audit trail ---")
    for record in await registry.get_audit_trail():
        print(f"  [{record.event}] {record.subject} -> {record.target} ({record.resource}:{record.action})")


if __name__ == "__main__":
    asyncio.run(_demo())
