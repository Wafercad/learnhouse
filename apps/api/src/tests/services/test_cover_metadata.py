"""Real course visibility, integration identity, and per-item read checks."""
import pytest
from fastapi import HTTPException
from starlette.requests import Request

from src.db.courses.courses import Course
from src.db.users import APITokenUser
from src.services.courses.cover_metadata import published_course_covers


def request():
    return Request({"type": "http", "method": "POST", "path": "/", "headers": [], "query_string": b""})


@pytest.mark.asyncio
async def test_batch_limits_visibility_and_rechecks_current_state(db, org, other_org, course, monkeypatch):
    monkeypatch.setattr("src.security.service_integration._feature_enabled", lambda: True)
    token = APITokenUser(org_id=org.id, is_service_integration=True, rights={"courses": {"action_read": True}})
    ids = [course.course_uuid, "course_elsewhere", "course_draft", "course_missing", course.course_uuid]
    course.thumbnail_image = "first.png"
    db.add(course)
    for uuid, owner, published in [(ids[1], other_org, True), (ids[2], org, False)]:
        fields = course.model_dump(exclude={"id", "course_uuid", "org_id", "published"})
        db.add(Course(**fields, course_uuid=uuid, org_id=owner.id, published=published))
    await db.commit()
    async def read():
        return await published_course_covers(request(), db, token, org.id, ids)
    assert await read() == [{"course_uuid": ids[0], "org_uuid": org.org_uuid, "thumbnail_image": "first.png"}]
    token.rights = {"courses": {"action_read": False}}
    assert await read() == []
    token.rights = {"courses": {"action_read": True}}
    course.published = False
    await db.commit()
    assert await read() == []


@pytest.mark.parametrize("enabled,integration,org_id", [(False, True, 1), (True, False, 1), (True, True, 2)])
@pytest.mark.asyncio
async def test_wrong_principal_rejected_before_lookup(monkeypatch, enabled, integration, org_id):
    monkeypatch.setattr("src.security.service_integration._feature_enabled", lambda: enabled)
    token = APITokenUser(org_id=org_id, is_service_integration=integration)
    with pytest.raises(HTTPException) as rejected:
        await published_course_covers(request(), None, token, 1, ["course_one"])
    assert rejected.value.status_code == 403


@pytest.mark.asyncio
async def test_http_rejects_out_of_bounds_cover_requests():
    from fastapi import FastAPI
    from httpx import ASGITransport, AsyncClient

    from src.core.events.database import get_db_session
    from src.routers.courses.courses import router
    from src.security.auth import get_current_user
    from src.security.features_utils.dependencies import require_courses_feature

    app = FastAPI()
    app.include_router(router)
    for dependency in (get_db_session, get_current_user, require_courses_feature):
        app.dependency_overrides[dependency] = lambda: None
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://fixture") as client:
        for ids in ([], ["a"] * 33, [""], ["x" * 129]):
            response = await client.post("/orgs/1/cover-metadata", json=ids)
            assert response.status_code == 422
