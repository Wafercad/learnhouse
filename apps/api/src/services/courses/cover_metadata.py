"""The Academy integration's bounded, current catalog-thumbnail projection."""

from fastapi import HTTPException, Request
from sqlmodel import select
from sqlmodel.ext.asyncio.session import AsyncSession

from src.db.courses.courses import Course
from src.db.organizations import Organization
from src.db.users import APITokenUser
from src.security.rbac import AccessAction, AccessContext, check_resource_access
from src.security.service_integration import service_integration_allowed


async def published_course_covers(
    request: Request, db: AsyncSession, principal, org_id: int, course_uuids: list[str],
) -> list[dict[str, str]]:
    if not isinstance(principal, APITokenUser) or not service_integration_allowed(principal) or principal.org_id != org_id:
        raise HTTPException(403, "Course cover lookup requires this organization's Academy integration")
    rows = await db.execute(
        select(Course.course_uuid, Organization.org_uuid, Course.thumbnail_image)
        .join(Organization, Organization.id == Course.org_id)
        .where(Course.org_id == org_id, Course.published.is_(True), Course.course_uuid.in_(course_uuids))
    )
    covers = []
    for course, org, filename in rows:
        if filename:
            decision = await check_resource_access(
                request, db, principal, course, AccessAction.READ,
                context=AccessContext.DASHBOARD, raise_on_deny=False,
            )
            if decision.allowed:
                covers.append(dict(course_uuid=course, org_uuid=org, thumbnail_image=filename))
    return covers
