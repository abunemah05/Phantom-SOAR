import json
from math import isfinite
from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from backend import ratelimit
from backend.database import get_db
from backend.dependencies import require_ingest_token
from backend.engine.ingest import IngestResult, ingest_alert_with_details

router = APIRouter(
    prefix="/webhooks",
    tags=["Webhooks & Ingestion"],
    # Per-address request cap first, then the sender credential (bad tokens are throttled inside it).
    dependencies=[Depends(ratelimit.ip_rate_limit("webhooks")), Depends(require_ingest_token)],
)

MAX_WEBHOOK_BODY_BYTES = 1024 * 1024
MAX_WEBHOOK_DEPTH = 32

_JSON_OBJECT_BODY = {
    "requestBody": {
        "required": True,
        "content": {"application/json": {"schema": {"type": "object", "additionalProperties": True}}},
    }
}


def _validate_json_value(value: Any, depth: int = 0) -> None:
    """Accept extensible vendor JSON that can be stored and served on both databases."""
    if depth > MAX_WEBHOOK_DEPTH:
        raise ValueError(f"Alert payload cannot be nested more than {MAX_WEBHOOK_DEPTH} levels.")
    if isinstance(value, dict):
        for key, item in value.items():
            _validate_json_value(key, depth + 1)
            _validate_json_value(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _validate_json_value(item, depth + 1)
    elif isinstance(value, str):
        # PostgreSQL text rejects NUL. Unpaired surrogates also fail when encoded for the API.
        if "\x00" in value:
            raise ValueError("Alert payload cannot contain null characters in strings.")
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("Alert payload contains invalid Unicode text.") from exc
    elif isinstance(value, float) and not isfinite(value):
        raise ValueError("Alert payload numbers must be finite.")


async def read_json_payload(request: Request) -> Dict[str, Any]:
    """Read the body as a JSON object, rejecting anything over 1 MB with 413."""
    declared = request.headers.get("content-length")
    if declared:
        try:
            declared_size = int(declared)
        except ValueError:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid Content-Length header.")
        if declared_size < 0:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid Content-Length header.")
        if declared_size > MAX_WEBHOOK_BODY_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"Alert payload exceeds {MAX_WEBHOOK_BODY_BYTES} bytes.",
            )

    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > MAX_WEBHOOK_BODY_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"Alert payload exceeds {MAX_WEBHOOK_BODY_BYTES} bytes.",
            )
        body.extend(chunk)

    try:
        payload = json.loads(body)
    except (ValueError, RecursionError):
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="Request body is not valid JSON.")
    if not isinstance(payload, dict):
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="Request body must be a JSON object.")
    try:
        _validate_json_value(payload)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    return payload


def _base_response(result: IngestResult, label: str) -> Dict[str, Any]:
    alert = result.alert
    message = f"{label} {alert.rule_id} ingested as Alert #{alert.alert_id}."
    if result.processing == "failed":
        message += " Automated triage failed; the alert is waiting for an analyst."
    return {
        "status": "Success",
        "message": message,
        "alert_id": alert.alert_id,
        "severity": alert.severity,
        "current_status": alert.status,
        "celery_background_dispatched": result.celery_dispatched,
        "processing": result.processing,
        "severity_basis": result.severity_basis,
        "escalated_from": result.escalated_from,
        "ioc_count": len(result.artifacts),
        "iocs_dropped": result.iocs_dropped,
        "iocs": result.artifacts,
    }


@router.post("/wazuh", status_code=status.HTTP_201_CREATED, openapi_extra=_JSON_OBJECT_BODY)
def ingest_wazuh_alert(request: Request, payload: Dict[str, Any] = Depends(read_json_payload), db: Session = Depends(get_db)):
    """Ingest a Wazuh alert (JSON). Severity comes from rule.level only.

    Requires the X-Phantom-Ingest-Token header.
    """
    result = ingest_alert_with_details(db, payload, "wazuh", ingest_sender=request.state.ingest_sender)
    return _base_response(result, "Wazuh alert")


@router.post("/edr", status_code=status.HTTP_201_CREATED, openapi_extra=_JSON_OBJECT_BODY)
def ingest_edr_alert(request: Request, payload: Dict[str, Any] = Depends(read_json_payload), db: Session = Depends(get_db)):
    """Ingest an EDR detection. Severity comes from the payload "severity" field
    (Critical/High/Medium/Low; anything else defaults to Medium).

    Requires the X-Phantom-Ingest-Token header.
    """
    result = ingest_alert_with_details(db, payload, "edr", ingest_sender=request.state.ingest_sender)
    response = _base_response(result, "EDR alert")
    response["target_host"] = result.identity.get("hostname")
    response["target_process"] = result.identity.get("process_name")
    return response


@router.post("/xdr", status_code=status.HTTP_201_CREATED, openapi_extra=_JSON_OBJECT_BODY)
def ingest_xdr_incident(request: Request, payload: Dict[str, Any] = Depends(read_json_payload), db: Session = Depends(get_db)):
    """Ingest an XDR correlated incident. Severity comes from the payload "severity" field
    (Critical/High/Medium/Low; anything else defaults to Medium).

    Requires the X-Phantom-Ingest-Token header.
    """
    result = ingest_alert_with_details(db, payload, "xdr", ingest_sender=request.state.ingest_sender)
    response = _base_response(result, "XDR incident")
    response["correlated_layers"] = result.identity.get("correlated_layers", [])
    return response
