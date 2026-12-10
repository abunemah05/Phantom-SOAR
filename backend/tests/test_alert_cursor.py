"""Stable alert pagination under concurrent intake."""
from datetime import datetime, timedelta, timezone

from backend.crud import create_alert, create_ioc_artifact
from backend.database import SessionLocal


def test_cursor_keeps_page_boundary_stable_after_new_alert(client, admin_headers):
    with SessionLocal() as db:
        def add_alert(created_at, status="ReviewCursor"):
            return create_alert(db, {
                "rule_id": "cursor-test",
                "source": "test",
                "severity": "Low",
                "status": status,
                "created_at": created_at,
            }).alert_id

        now = datetime.now(timezone.utc)
        older = add_alert(now - timedelta(seconds=1))
        tied_first = add_alert(now)
        tied_second = add_alert(now)
        add_alert(now, status="Closed")
        create_ioc_artifact(db, tied_first, "IP", "192.0.2.12", threat_score=92, verdict="Malicious")
        create_ioc_artifact(db, tied_first, "Domain", "fixture.example", threat_score=0)

        def page(**params):
            result = client.get("/api/alerts", headers=admin_headers, params={
                "status": "ReviewCursor", **params,
            })
            assert result.status_code == 200, result.text
            return [alert["alert_id"] for alert in result.json()]

        assert page(limit=1) == [tied_second]
        newest = add_alert(now + timedelta(seconds=1))
        assert page(limit=2, before_id=tied_second) == [tied_first, older]
        assert page(limit=4) == [newest, tied_second, tied_first, older]

        response = client.get("/api/alerts", headers=admin_headers, params={
            "status": "ReviewCursor", "before_id": tied_second, "limit": 1,
        })
        assert response.status_code == 200
        item, = response.json()
        assert (item["ioc_count"], item["max_threat_score"], item["malicious_ioc_count"]) == (2, 92, 1)
