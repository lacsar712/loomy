import uuid
import os
from collections.abc import Generator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.api.deps import get_current_user
from app.db.session import get_db
from app.main import app
from app.modules.users.model import User
from app.modules.workspaces.model import Workspace, WorkspaceMember

TEST_DATABASE_URL = os.environ.get(
    "TEST_DATABASE_URL",
    "postgresql://postgres:postgres@localhost:15432/loomy_test",
)

engine = create_engine(TEST_DATABASE_URL)
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


@pytest.fixture
def db() -> Generator[Session, None, None]:
    """Each test runs inside a transaction that is rolled back afterward,
    so tests never leave residue in loomy_test and can run in any order."""
    connection = engine.connect()
    transaction = connection.begin()
    session = TestingSessionLocal(bind=connection)

    try:
        yield session
    finally:
        session.close()
        transaction.rollback()
        connection.close()


@pytest.fixture
def client(db: Session) -> Generator[TestClient, None, None]:
    def _get_db_override() -> Generator[Session, None, None]:
        yield db

    app.dependency_overrides[get_db] = _get_db_override
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


def make_user(
    db: Session,
    *,
    email: str | None = None,
    username: str | None = None,
    first_name: str | None = "Test",
    last_name: str | None = "User",
) -> User:
    """Create and persist a real User row for use in tests."""
    unique = uuid.uuid4().hex[:8]
    user = User(
        email=email or f"user-{unique}@test.com",
        username=username or f"user{unique}",
        # Password hash is irrelevant here since tests authenticate via
        # the get_current_user override, not a real login flow.
        hashed_password="not-a-real-hash",
        first_name=first_name,
        last_name=last_name,
        email_verified=False,
    )
    db.add(user)
    db.flush()
    db.refresh(user)
    return user


def make_workspace(db: Session, *, owner: User, name: str = "Test Workspace") -> Workspace:
    """Create a workspace owned by `owner`, and add the owner as a member
    (mirrors workspaces/repository.py's create())."""
    unique = uuid.uuid4().hex[:8]
    workspace = Workspace(name=name, slug=f"test-workspace-{unique}", owner_id=owner.id)
    db.add(workspace)
    db.flush()
    db.refresh(workspace)
    member = WorkspaceMember(workspace_id=workspace.id, user_id=owner.id, role="owner")
    db.add(member)
    db.flush()
    return workspace


def add_member(db: Session, *, workspace: Workspace, user: User, role: str = "member") -> None:
    member = WorkspaceMember(workspace_id=workspace.id, user_id=user.id, role=role)
    db.add(member)
    db.flush()


def auth_as(client: TestClient, user: User) -> None:
    """Override get_current_user so requests through `client` are
    authenticated as `user`, without going through a real JWT login."""
    app.dependency_overrides[get_current_user] = lambda: user


class _FakeLoginScript:
    """Test double for the redis-py Lua Script object used by the login
    rate limiter. Mirrors _RECORD_FAILURE_SCRIPT in app.core.login_rate_limit:
    INCR the key, and EXPIRE it only when it is first created (the start
    of the fixed 15-minute window)."""

    def __init__(self, redis: "FakeLoginRedis") -> None:
        self._redis = redis

    def __call__(self, keys: list[str], args: list[object]) -> int:
        key = keys[0]
        ttl = int(args[0])
        count = self._redis.incr(key)
        if count == 1:
            self._redis.expire(key, ttl)
        return count


class FakeLoginRedis:
    """Minimal redis-py stand-in for the login rate limiter (get / incr /
    expire / register_script / delete). Counters and TTLs live in memory;
    `expire_calls` lets tests assert the window TTL is set exactly once
    per window and never refreshed by later failures."""

    def __init__(self, *, fail: bool = False) -> None:
        self._fail = fail
        self.counters: dict[str, int] = {}
        self.ttls: dict[str, int] = {}
        self.expire_calls: list[tuple[str, int]] = []

    def get(self, key: str) -> str | None:
        if self._fail:
            raise ConnectionError("redis unreachable")
        value = self.counters.get(key)
        return str(value) if value is not None else None

    def incr(self, key: str) -> int:
        self.counters[key] = self.counters.get(key, 0) + 1
        return self.counters[key]

    def expire(self, key: str, seconds: int) -> bool:
        self.expire_calls.append((key, seconds))
        self.ttls[key] = seconds
        return True

    def register_script(self, _script: str) -> _FakeLoginScript:
        return _FakeLoginScript(self)

    def delete(self, key: str) -> None:
        self.counters.pop(key, None)
        self.ttls.pop(key, None)


@pytest.fixture
def fake_login_redis(monkeypatch: pytest.MonkeyPatch) -> FakeLoginRedis:
    """Point the login rate limiter at an in-memory Redis so 429 behavior
    is deterministic and never depends on (or pollutes) a real Redis."""
    from app.core import login_rate_limit

    fake = FakeLoginRedis()
    monkeypatch.setattr(login_rate_limit, "get_redis", lambda: fake)
    return fake