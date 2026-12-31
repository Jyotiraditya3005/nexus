"""
Tamper-evident audit log.

Events form one HMAC-SHA256 chain per organization: each event's hash covers
its content, its sequence number and the previous hash. The key lives outside
the database, so somebody who can edit rows cannot recompute a valid chain.

A chain alone cannot reveal that its newest events were cut off together with
the head row. `checkpoint()` therefore appends a signed copy of the head to a
file outside the database, and `verify()` checks the chain against it. Ship
that file to write-once storage for the guarantee to survive a host compromise.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Any

from sqlalchemy import event as sa_event
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db.models import AuditChainHead, AuditEvent, gen_id
from ..gateway.events import bus
from ..observability import correlation_id
from ..util import canonical_json, utcnow
from .redaction import redact

GENESIS = "0" * 64


@dataclass(frozen=True)
class Actor:
    type: str  # agent | user | service | system
    name: str
    id: str | None = None


SYSTEM = Actor("system", "nexus")


def _mac(message: str) -> str:
    return hmac.new(get_settings().audit_key.encode(), message.encode(), hashlib.sha256).hexdigest()


def _event_hash(e: AuditEvent) -> str:
    return _mac(
        canonical_json(
            [
                e.org_id, e.seq, e.id, e.event_type, e.actor_type, e.actor_id, e.actor_name, e.execution_id,
                e.correlation_id, e.agent_name, e.server_name, e.tool_name, e.detail,
                e.timestamp.isoformat(), e.prev_hash,
            ]
        )
    )


def record(
    db: Session,
    *,
    org_id: str,
    event_type: str,
    actor: Actor,
    agent_name: str | None = None,
    server_name: str | None = None,
    tool_name: str | None = None,
    execution_id: str | None = None,
    detail: dict[str, Any] | None = None,
) -> AuditEvent:
    chain = db.info.setdefault("audit_chain", {})
    if org_id not in chain:
        db.flush()
        chain[org_id] = _lock_head(db, org_id)
    seq, prev = chain[org_id]
    seq += 1
    entry = AuditEvent(
        id=gen_id(),
        org_id=org_id,
        seq=seq,
        event_type=event_type,
        actor_type=actor.type,
        actor_id=actor.id,
        actor_name=actor.name,
        execution_id=execution_id,
        correlation_id=correlation_id.get(),
        agent_name=agent_name,
        server_name=server_name,
        tool_name=tool_name,
        detail=json.loads(json.dumps(redact(detail or {}), default=str)),
        timestamp=utcnow(),
        prev_hash=prev,
    )
    entry.hash = _event_hash(entry)
    db.add(entry)
    chain[org_id] = (seq, entry.hash)
    return entry


def _lock_head(db: Session, org_id: str) -> tuple[int, str]:
    """
    Take the organization's chain for the rest of this transaction. The update
    changes nothing, but it holds the row lock, so concurrent writers queue here
    and each continues from the hash its predecessor committed.
    """
    row = db.execute(
        update(AuditChainHead)
        .where(AuditChainHead.org_id == org_id)
        .values(seq=AuditChainHead.seq)
        .returning(AuditChainHead.seq, AuditChainHead.hash)
        .execution_options(synchronize_session=False)
    ).first()
    if row is None:
        db.add(AuditChainHead(org_id=org_id, seq=0, hash=GENESIS))
        db.flush()
        return 0, GENESIS
    return row.seq, row.hash


@sa_event.listens_for(Session, "before_commit")
def _store_heads(session: Session) -> None:
    for org_id, (seq, digest) in session.info.get("audit_chain", {}).items():
        session.execute(
            update(AuditChainHead)
            .where(AuditChainHead.org_id == org_id)
            .values(seq=seq, hash=digest)
            .execution_options(synchronize_session=False)
        )


@sa_event.listens_for(Session, "after_rollback")
def _forget_heads(session: Session) -> None:
    session.info.pop("audit_chain", None)


@sa_event.listens_for(Session, "after_commit")
def _wake_streams(session: Session) -> None:
    if session.info.pop("audit_chain", None):
        bus.wake()


# ------------------------------------------------- checkpoints & verify --
def checkpoint(db: Session, org_id: str) -> dict | None:
    head = db.get(AuditChainHead, org_id, populate_existing=True)
    if head is None or head.seq == 0:
        return None
    entry = {"org_id": org_id, "seq": head.seq, "hash": head.hash, "at": utcnow().isoformat()}
    entry["signature"] = _mac(canonical_json(["checkpoint", entry["org_id"], entry["seq"], entry["hash"], entry["at"]]))
    path = get_settings().audit_checkpoint_path
    existing = load_checkpoints(org_id)
    if path and not (existing and existing[-1]["seq"] == head.seq):
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a") as fh:
            fh.write(json.dumps(entry) + "\n")
    return entry


def load_checkpoints(org_id: str) -> list[dict]:
    path = get_settings().audit_checkpoint_path
    if not path or not path.exists():
        return []
    return [c for c in (json.loads(line) for line in path.read_text().splitlines() if line) if c["org_id"] == org_id]


def verify(db: Session, org_id: str) -> dict:
    """Recompute the whole chain. Reports the first problem found."""
    head = db.get(AuditChainHead, org_id, populate_existing=True)
    checkpoints = {}
    for c in load_checkpoints(org_id):
        expected = _mac(canonical_json(["checkpoint", c["org_id"], c["seq"], c["hash"], c["at"]]))
        if not hmac.compare_digest(expected, c.get("signature", "")):
            return _broken(0, c["seq"], "a checkpoint has an invalid signature")
        checkpoints[c["seq"]] = c["hash"]
    prev, count = GENESIS, 0
    rows = db.scalars(
        select(AuditEvent).where(AuditEvent.org_id == org_id).order_by(AuditEvent.seq).execution_options(yield_per=1000)
    )
    for e in rows:
        if head is not None and e.seq > head.seq:
            break  # written after we read the head
        count += 1
        if e.seq != count:
            return _broken(count - 1, count, "an event is missing")
        if e.prev_hash != prev:
            return _broken(count - 1, e.seq, "the link to the previous event does not match")
        if not hmac.compare_digest(_event_hash(e), e.hash):
            return _broken(count - 1, e.seq, "the event content was altered")
        if e.seq in checkpoints and checkpoints[e.seq] != e.hash:
            return _broken(count - 1, e.seq, "the event does not match its signed checkpoint")
        prev = e.hash
    if checkpoints and max(checkpoints) > count:
        return _broken(count, count + 1, "events covered by a signed checkpoint are missing")
    if head is not None and (head.seq != count or head.hash != prev):
        return _broken(count, count + 1, "the newest events are missing")
    return {"valid": True, "events_checked": count, "checkpoints_checked": len(checkpoints), "head": prev}


def _broken(ok: int, seq: int, reason: str) -> dict:
    return {"valid": False, "events_checked": ok, "first_problem_seq": seq, "reason": reason}
