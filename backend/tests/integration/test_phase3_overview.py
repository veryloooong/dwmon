from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from app.db.models import Finding, PipelineRun, Source

pytestmark = pytest.mark.phase3_pending

STATS = "/api/v1/overview/stats"


async def test_overview_stats_require_authentication(api_client):
    response = await api_client.get(STATS)
    assert response.status_code == 401


async def test_overview_stats_cover_active_findings_beyond_the_dashboard_page(api_app, api_client, login_as):
    now = datetime.now(UTC)
    recent = now - timedelta(hours=3)
    previous = now - timedelta(days=2)
    old = now - timedelta(days=9)
    async with api_app.state.session_factory() as session:
        seeded = (await session.execute(select(Finding))).scalar_one()
        seeded.retrieved_at = recent
        seeded.source_label = "Synthetic recent source"

        def finding(index, retrieved_at, source_label, deleted_at=None):
            return Finding(
                dedupe_key=f"{index:064d}", account_id=seeded.account_id, domain=seeded.domain,
                username=seeded.username, username_lower=seeded.username_lower, identity_class=seeded.identity_class,
                retrieved_at=retrieved_at, source_label=source_label, deleted_at=deleted_at,
            )

        # An older source alone exceeds the original dashboard's 200-row request.
        session.add_all([finding(i, old, "Synthetic older source") for i in range(200)])
        session.add(finding(200, previous, "Synthetic older source"))
        session.add(finding(201, recent, "Synthetic deleted source", deleted_at=now))

        active_source = Source(
            name="synthetic-active-source", kind="web_bs4", enabled=True,
            quota_state={"circuit_open_until": (now + timedelta(hours=1)).isoformat()},
        )
        expired_source = Source(
            name="synthetic-expired-source", kind="web_bs4", enabled=True,
            quota_state={"circuit_open_until": (now - timedelta(hours=1)).isoformat()},
        )
        session.add_all([active_source, expired_source])
        await session.flush()
        session.add_all([
            PipelineRun(source_id=active_source.id, status="running", trigger="manual"),
            PipelineRun(source_id=expired_source.id, status="succeeded", trigger="manual", finished_at=now),
        ])
        await session.commit()

    response = await api_client.get(STATS, headers=await login_as("viewer"))
    assert response.status_code == 200
    stats = response.json()
    assert stats["findings_total"] == 202
    assert stats["new_findings_24h"] == 1
    assert stats["new_findings_7d"] == 2
    assert stats["quota_alerts"] == 1
    assert stats["running_jobs"] == 1
    assert {row["source_label"]: row["count"] for row in stats["findings_by_source"]} == {
        "Synthetic recent source": 1,
        "Synthetic older source": 201,
    }
    by_day = {row["date"]: row["count"] for row in stats["findings_by_day"]}
    assert by_day[recent.date().isoformat()] == 1
    assert by_day[previous.date().isoformat()] == 1
