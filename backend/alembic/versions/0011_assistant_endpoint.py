"""Store the full Chat Completions endpoint and preserve existing provider URLs."""

import sqlalchemy as sa

from alembic import op

revision = "0011_assistant_endpoint"
down_revision = "0010_assistant"
branch_labels = None
depends_on = None

_SUFFIX = "/chat/completions"


def upgrade() -> None:
    op.alter_column(
        "assistant_settings", "base_url", new_column_name="endpoint_url",
        existing_type=sa.String(512), type_=sa.String(529),
    )
    settings = sa.table("assistant_settings", sa.column("endpoint_url", sa.String))
    op.execute(settings.update().values(endpoint_url=sa.func.rtrim(settings.c.endpoint_url, "/") + _SUFFIX))


def downgrade() -> None:
    settings = sa.table("assistant_settings", sa.column("endpoint_url", sa.String))
    endpoint = settings.c.endpoint_url
    # Older versions can reconstruct URLs with the standard suffix.
    op.execute(
        settings.update()
        .where(endpoint.endswith(_SUFFIX))
        .values(endpoint_url=sa.func.substr(endpoint, 1, sa.func.length(endpoint) - len(_SUFFIX)))
    )
    op.alter_column(
        "assistant_settings", "endpoint_url", new_column_name="base_url",
        existing_type=sa.String(529),
    )
