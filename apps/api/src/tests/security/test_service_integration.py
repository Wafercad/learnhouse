"""Wafercad service-integration token — the security invariants (fork spec §5).

Unit-tests the two dependencies by patching the auth seam (`get_authenticated_user`,
lazily imported by the module) to inject a chosen principal, and toggling the
feature flag via `_feature_enabled`. The real user/org rows come from the shared
conftest fixtures (in-memory SQLite).
"""

import pytest
from fastapi import HTTPException

import src.security.auth as auth
from src.db.users import APITokenUser
from src.security import service_integration as si


class _URL:
    def __init__(self, path: str) -> None:
        self.path = path


class _Client:
    host = "1.2.3.4"


class _Req:
    def __init__(self, headers=None, method="POST", path="/api/v1/trail/x"):
        self.headers = headers or {}
        self.method = method
        self.url = _URL(path)
        self.client = _Client()


def _service_token(org_id=1):
    return APITokenUser(
        id=1,
        user_uuid="apitoken_svc",
        username="api_token",
        org_id=org_id,
        token_name="campus",
        created_by_user_id=1,
        is_service_integration=True,
    )


def _plain_token(org_id=1):
    return APITokenUser(id=2, org_id=org_id, token_name="plain", created_by_user_id=1)


def _patch_principal(monkeypatch, principal):
    async def _fake(request, db_session):
        return principal

    monkeypatch.setattr(auth, "get_authenticated_user", _fake)


def _capture(calls):
    async def _rec(**kwargs):
        calls.append(kwargs)

    return _rec


@pytest.fixture(autouse=True)
def _feature_on(monkeypatch):
    monkeypatch.setattr(si, "_feature_enabled", lambda: True)


# --- resolve_effective_user ------------------------------------------------
async def test_header_on_non_service_token_is_403(db, monkeypatch):
    _patch_principal(monkeypatch, _plain_token())
    req = _Req(headers={si.ON_BEHALF_HEADER: "apitoken_target"})
    with pytest.raises(HTTPException) as err:
        await si.resolve_effective_user(req, db)
    assert err.value.status_code == 403


async def test_header_absent_session_user_is_unchanged(db, monkeypatch, admin_user):
    _patch_principal(monkeypatch, admin_user)
    result = await si.resolve_effective_user(_Req(headers={}), db)
    assert result is admin_user


async def test_service_token_without_header_is_400(db, monkeypatch):
    _patch_principal(monkeypatch, _service_token())
    with pytest.raises(HTTPException) as err:
        await si.resolve_effective_user(_Req(headers={}), db)
    assert err.value.status_code == 400


async def test_on_behalf_resolves_learner_and_audits(db, monkeypatch, admin_user):
    calls = []
    monkeypatch.setattr(si, "record_audit_event", _capture(calls))
    _patch_principal(monkeypatch, _service_token(org_id=1))
    req = _Req(headers={si.ON_BEHALF_HEADER: admin_user.user_uuid})
    result = await si.resolve_effective_user(req, db)
    assert result.user_uuid == admin_user.user_uuid
    assert not isinstance(result, APITokenUser)  # a normal learner principal
    assert len(calls) == 1
    assert calls[0]["metadata"]["actor"] == "service_token"


async def test_on_behalf_cross_org_is_403(db, monkeypatch, admin_user):
    monkeypatch.setattr(si, "record_audit_event", _capture([]))
    _patch_principal(monkeypatch, _service_token(org_id=2))  # target is in org 1
    req = _Req(headers={si.ON_BEHALF_HEADER: admin_user.user_uuid})
    with pytest.raises(HTTPException) as err:
        await si.resolve_effective_user(req, db)
    assert err.value.status_code == 403


async def test_on_behalf_unknown_user_is_404(db, monkeypatch):
    _patch_principal(monkeypatch, _service_token())
    req = _Req(headers={si.ON_BEHALF_HEADER: "nope_uuid"})
    with pytest.raises(HTTPException) as err:
        await si.resolve_effective_user(req, db)
    assert err.value.status_code == 404


async def test_feature_off_rejects_on_behalf(db, monkeypatch):
    monkeypatch.setattr(si, "_feature_enabled", lambda: False)
    _patch_principal(monkeypatch, _service_token())
    req = _Req(headers={si.ON_BEHALF_HEADER: "x"})
    with pytest.raises(HTTPException) as err:
        await si.resolve_effective_user(req, db)
    assert err.value.status_code == 403


# --- require_trail_principal (router gate) ---------------------------------
async def test_gate_blocks_api_token_when_feature_off(db, monkeypatch):
    monkeypatch.setattr(si, "_feature_enabled", lambda: False)
    _patch_principal(monkeypatch, _service_token())
    with pytest.raises(HTTPException) as err:
        await si.require_trail_principal(_Req(), db)
    assert err.value.status_code == 403


async def test_gate_admits_service_token_when_feature_on(db, monkeypatch):
    _patch_principal(monkeypatch, _service_token())
    result = await si.require_trail_principal(_Req(), db)
    assert isinstance(result, APITokenUser)


async def test_gate_admits_session_user(db, monkeypatch, admin_user):
    _patch_principal(monkeypatch, admin_user)
    result = await si.require_trail_principal(_Req(), db)
    assert result is admin_user


# --- block-upload gate (course Markdown importer) ---------------------------


def _plain_token(org_id=1):
    return APITokenUser(
        id=2,
        user_uuid="apitoken_plain",
        username="api_token",
        org_id=org_id,
        token_name="ordinary",
        created_by_user_id=1,
        is_service_integration=False,
    )


def test_service_integration_allowed_only_for_the_service_token(monkeypatch):
    monkeypatch.setattr(si, "_feature_enabled", lambda: True)
    assert si.service_integration_allowed(_service_token()) is True
    # An ordinary org token stays out: the gate is for the platform's own
    # integration, not for every token the org has issued.
    assert si.service_integration_allowed(_plain_token()) is False


def test_service_integration_allowed_is_false_when_the_feature_is_off(monkeypatch):
    monkeypatch.setattr(si, "_feature_enabled", lambda: False)
    assert si.service_integration_allowed(_service_token()) is False


def test_service_integration_allowed_is_false_for_a_session_user(monkeypatch):
    monkeypatch.setattr(si, "_feature_enabled", lambda: True)
    assert si.service_integration_allowed(object()) is False


# --- authoring-only sessions (learners use Cloud Campus) ----------------------


async def test_learner_session_is_refused_when_feature_on(db, monkeypatch, regular_user):
    with pytest.raises(HTTPException) as exc:
        await si.require_authoring_session(db, regular_user)
    assert exc.value.status_code == 403


async def test_author_session_is_admitted_when_feature_on(db, monkeypatch, admin_user):
    await si.require_authoring_session(db, admin_user)


async def test_superadmin_session_is_admitted_when_feature_on(db, monkeypatch, regular_user):
    regular_user.is_superadmin = True
    await si.require_authoring_session(db, regular_user)


async def test_learner_session_is_unchanged_when_feature_off(db, monkeypatch, regular_user):
    monkeypatch.setattr(si, "_feature_enabled", lambda: False)
    await si.require_authoring_session(db, regular_user)


async def test_get_current_user_refuses_a_learner_cookie(db, monkeypatch, regular_user):
    from types import SimpleNamespace
    from unittest.mock import Mock

    from src.services.auth.session import mint_session_tokens

    req = Mock()
    req.headers = {"Authorization": ""}
    req.cookies = {auth.JWT_COOKIE_NAME: mint_session_tokens(regular_user.email).access_token}
    req.state = SimpleNamespace()
    with pytest.raises(HTTPException) as exc:
        await auth.get_current_user(req, db)
    assert exc.value.status_code == 403
