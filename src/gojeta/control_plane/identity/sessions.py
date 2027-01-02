"""Server-side browser sessions in Redis (ROADMAP M8).

The cookie carries a random session ID; Redis stores the record under the SHA-256 of that ID,
so a Redis dump does not yield usable cookies. 8 h absolute, 30 min idle. Each session has its
own CSRF token for the double-submit check on non-GET requests.
"""

import hashlib
import json
import secrets
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta

import redis

from gojeta.common.time import utcnow

__all__ = ["ABSOLUTE", "IDLE", "Session", "SessionStore"]

ABSOLUTE = timedelta(hours=8)
IDLE = timedelta(minutes=30)
_TOUCH_EVERY = timedelta(seconds=60)


@dataclass
class Session:
    user_id: str
    active_org: str
    mfa: bool
    csrf: str
    created_at: str
    last_seen: str
    amr: list[str] = field(default_factory=list)


def _key(sid: str) -> str:
    return "session:" + hashlib.sha256(sid.encode()).hexdigest()


class SessionStore:
    def __init__(self, r: redis.Redis) -> None:
        self.r = r

    def create(
        self, *, user_id: str, active_org: str, mfa: bool, amr: list[str]
    ) -> tuple[str, Session]:
        sid = secrets.token_urlsafe(32)
        now = utcnow().isoformat()
        s = Session(user_id=user_id, active_org=active_org, mfa=mfa, amr=amr,
                    csrf=secrets.token_urlsafe(32), created_at=now, last_seen=now)  # fmt: skip
        self.r.set(_key(sid), json.dumps(asdict(s)), ex=int(ABSOLUTE.total_seconds()))
        return sid, s

    def load(self, sid: str, now: datetime | None = None) -> Session | None:
        """The live session, or None if missing, idle too long or past its absolute limit."""
        raw = self.r.get(_key(sid))
        if raw is None:
            return None
        try:
            s = Session(**json.loads(raw))
            created = datetime.fromisoformat(s.created_at)
            seen = datetime.fromisoformat(s.last_seen)
        except (TypeError, ValueError):
            self.r.delete(_key(sid))
            return None
        now = now or utcnow()
        if now - created > ABSOLUTE or now - seen > IDLE:
            self.r.delete(_key(sid))
            return None
        if now - seen > _TOUCH_EVERY:
            s.last_seen = now.isoformat()
            self.save(sid, s)
        return s

    def save(self, sid: str, s: Session) -> None:
        ttl = self.r.ttl(_key(sid))
        if isinstance(ttl, int) and ttl > 0:
            self.r.set(_key(sid), json.dumps(asdict(s)), ex=ttl)

    def delete(self, sid: str) -> None:
        self.r.delete(_key(sid))
