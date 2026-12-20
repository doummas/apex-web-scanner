import pytest, os, tempfile
from apex import catalogue
from apex.config import Settings, reset_settings
from apex.core.scope import Scope, AuthorizationProfile, Mode, clear_emergency_stop
from apex.lab.apps import LabServer
from apex.db import make_engine, migrate

_TMP = tempfile.mkdtemp(prefix='apex-test-')
os.environ['APEX_DATABASE_URL'] = f'sqlite:///{_TMP}/default.db'
os.environ['APEX_DATA_DIR'] = _TMP
reset_settings()
catalogue.load()


@pytest.fixture(autouse=True)
def _clean_state():
    clear_emergency_stop()
    yield
    clear_emergency_stop()


@pytest.fixture
def engine(tmp_path):
    e = make_engine(f"sqlite:///{tmp_path}/t.db")
    migrate(e)
    return e


def lab_scope(**kw) -> Scope:
    base = dict(allow_cidrs=["127.0.0.0/8"], mode=Mode.LAB_ONLY, max_rps=50, max_concurrency=4,
                authorization=AuthorizationProfile(authorized_by="pytest", reference="local-lab", confirmed=True))
    base.update(kw)
    return Scope(**base)


@pytest.fixture(scope="session")
def servers():
    s = {k: LabServer(k).start() for k in ("vuln", "clean", "wp-vuln", "wp-clean", "soft404", "map", "map-clean")}
    yield s
    for v in s.values():
        v.stop()
