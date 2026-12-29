"""Shared fixtures: a real engine, database and API, each in a temporary folder."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from rakshak.api import create_app
from rakshak.apk.runner import analyse
from rakshak.audit import AuditLog, load_key
from rakshak.config import Paths
from rakshak.detection import Detector
from rakshak.engine import Engine
from rakshak.jobs import JobQueue
from rakshak.response import Responder
from rakshak.storage import Store

TOKEN = "test-token"
AUTH = {"Authorization": f"Bearer {TOKEN}"}
SAMPLE_APK = Path(__file__).parent / "fixtures" / "trojan_like_sample.apk"


@pytest.fixture
def services(tmp_path: Path):
    paths = Paths(tmp_path / "data").create()
    store = Store(paths.database)
    audit = AuditLog(store, load_key(paths.audit_key))
    engine = Engine(store, Detector(lookup=store.ioc_source))
    engine.start()
    responder = Responder(store, audit, paths.quarantine)
    yield store, audit, engine, responder, paths
    engine.stop()
    store.close()


@pytest.fixture
def jobs(services):
    store, _, engine, _, paths = services
    # Analyse in-process: the isolated runner has its own test.
    queue = JobQueue(store, engine, paths.uploads,
                     lambda path, bad, progress: analyse(path, bad, progress))
    queue.start()
    yield queue
    queue.stop()


@pytest.fixture
def client(services, jobs):
    store, audit, engine, responder, paths = services
    app = create_app(token=TOKEN, port=80, store=store, engine=engine, audit=audit,
                     responder=responder, jobs=jobs, paths=paths)
    return TestClient(app, base_url="http://127.0.0.1:80", headers={"host": "127.0.0.1:80"})
