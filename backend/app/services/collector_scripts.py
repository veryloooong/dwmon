from uuid import UUID

from pydantic import BaseModel, ConfigDict
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import CollectorScript
from app.script_runtime.protocol import script_digest


class ScriptBinding(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version_id: UUID


class UnapprovedScriptError(ValueError):
    """The script is missing, unapproved, or does not match its approved digest."""


async def approved_script(session: AsyncSession, binding: ScriptBinding) -> CollectorScript:
    version = await session.get(CollectorScript, binding.version_id, populate_existing=True)
    if version is None or version.status != "approved" or script_digest(version.code) != version.sha256:
        raise UnapprovedScriptError("An approved script version with a matching digest is required")
    return version
