"""Correct legacy Wazuh queue acknowledgments recorded as containment."""

from alembic import op
import sqlalchemy as sa

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade():
    db = op.get_bind()
    tables = sa.MetaData()
    actions = sa.Table("containment_actions", tables, autoload_with=db)
    alerts = sa.Table("alerts", tables, autoload_with=db)
    executions = sa.Table("playbook_executions", tables, autoload_with=db)
    proposals = sa.Table("agent_proposals", tables, autoload_with=db)

    # Older connector versions stored the provider in the action details and the
    # manager's acknowledgment under a nested details key.
    provider = actions.c.details["provider"].as_string()
    delivery = actions.c.details["details"]["delivery"].as_string()
    legacy_dispatch = (actions.c.status == "Success") & (
        provider.like("Wazuh Active Response%") | (delivery == "queued_by_manager")
    )
    affected = db.execute(sa.select(
        actions.c.action_id, actions.c.alert_id, actions.c.details,
    ).where(legacy_dispatch)).all()
    dispatched_by_alert = {}
    for action_id, alert_id, details in affected:
        db.execute(actions.update().where(actions.c.action_id == action_id).values(
            status="Dispatched", details={**details, "status": "Dispatched"},
        ))
        dispatched_by_alert.setdefault(alert_id, set()).add(action_id)

    for alert_id, dispatched_ids in dispatched_by_alert.items():
        confirmed = db.execute(sa.select(actions.c.action_id).where(
            actions.c.alert_id == alert_id,
            actions.c.status == "Success",
            sa.or_(actions.c.execution_mode.is_(None), actions.c.execution_mode != "simulated"),
            actions.c.connector.in_(("edr", "firewall", "iam")),
            actions.c.action_type.notin_(("unisolate_endpoint", "unblock_ip")),
        ).limit(1)).first()
        if confirmed is None:
            db.execute(alerts.update().where(
                alerts.c.alert_id == alert_id, alerts.c.status == "Contained",
            ).values(status="Dispatched"))
            db.execute(executions.update().where(
                executions.c.alert_id == alert_id, executions.c.mttr_seconds > 0,
            ).values(status="Dispatched (unconfirmed)", mttr_seconds=0.0))

        for proposal_id, results in db.execute(sa.select(
            proposals.c.proposal_id, proposals.c.execution_results,
        ).where(proposals.c.alert_id == alert_id)).all():
            if not isinstance(results, list):
                continue
            corrected = [
                {**result, "status": "Dispatched",
                 "details": {**(result.get("details") or {}), "status": "Dispatched"}}
                if isinstance(result, dict) and result.get("action_id") in dispatched_ids else result
                for result in results
            ]
            if corrected != results:
                db.execute(proposals.update().where(
                    proposals.c.proposal_id == proposal_id,
                ).values(execution_results=corrected))


def downgrade():
    # A downgrade must not restore the original inaccurate status or compute lost MTTR.
    pass
