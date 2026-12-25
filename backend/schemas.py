from typing import List, Optional, Any, Dict
from datetime import datetime
from pydantic import BaseModel, Field, ConfigDict

# --- Auth & User Schemas (NIST SP 800-63B Compliant) ---
class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=1, max_length=1024)
    mfa_code: Optional[str] = Field(default=None, max_length=16)  # required when MFA is enabled

class ChangePasswordRequest(BaseModel):
    """Always sent with the caller's own Bearer session. The account is the token's subject; `username`
    is accepted only for older clients and, when present, must match it."""
    username: Optional[str] = Field(default=None, max_length=100)
    current_password: Optional[str] = Field(default=None, max_length=1024)  # optional only for a forced first-login change
    new_password: str = Field(min_length=1, max_length=1024)
    mfa_code: Optional[str] = Field(default=None, max_length=16)  # required with current_password when MFA is enabled

class MFASetupResponse(BaseModel):
    secret: str
    provisioning_uri: str
    issuer: str
    account: str
    message: str

class MFAVerifyRequest(BaseModel):
    username: Optional[str] = None
    code: str

class MFADisableRequest(BaseModel):
    code: Optional[str] = Field(default=None, max_length=16)  # current TOTP code, required while MFA is enabled
    password: Optional[str] = Field(default=None, max_length=1024)  # current password, required while MFA is enabled

class MFAStatusResponse(BaseModel):
    mfa_enabled: bool
    status: str
    message: str

class UserResponse(BaseModel):
    user_id: int
    username: str
    role: str
    must_change_password: bool = False
    is_active: bool = True
    mfa_enabled: bool = False
    compromised_reset_required: bool = False
    is_service_account: bool = False
    api_key_prefix: Optional[str] = None  # non-secret lookup id of a service account's API key
    mfa_enrollment_required: bool = False  # policy require_mfa_for_admin and no MFA yet
    is_bootstrap_admin: bool = False  # the account created at first start (cannot be deleted or disabled)
    expires_at: Optional[str] = None  # service accounts: API key expiry
    ip_allowlist: Optional[List[str]] = None  # service accounts: source addresses allowed to use the key
    last_used_at: Optional[str] = None
    last_used_ip: Optional[str] = None
    password_changed_at: Optional[str] = None
    created_at: Optional[str] = None
    # GET /users only: what the signed-in administrator may do to this account, from backend/rbac.py
    # {action: {allowed, reason, step_up}}. The server enforces the same answer on every request.
    account_actions: Optional[Dict[str, Dict[str, Any]]] = None
    model_config = ConfigDict(from_attributes=True)

class UserCreateResponse(UserResponse):
    temporary_password: str  # shown once; the operator must change it at first sign-in

class StepUpConfirmation(BaseModel):
    """The acting administrator re-proves who they are before a sensitive account change (docs/ACCESS_CONTROL.md)."""
    model_config = ConfigDict(extra="forbid")
    current_password: str = Field(min_length=1, max_length=1024, repr=False)  # the acting admin's OWN password
    mfa_code: Optional[str] = Field(default=None, max_length=16, repr=False)  # required when the acting admin has MFA

class StepUpBody(BaseModel):
    """Optional body of POST/DELETE account endpoints."""
    model_config = ConfigDict(extra="forbid")
    confirmation: Optional[StepUpConfirmation] = None

class ServiceAccountCreateRequest(BaseModel):
    # Unknown fields are captured (not silently dropped) so the endpoint can refuse and audit them.
    model_config = ConfigDict(extra="allow")
    username: str = Field(min_length=1, max_length=50)  # e.g. "triage-agent"
    expires_in_days: Optional[int] = Field(default=None, ge=1, le=3650)  # key lifetime in days; omit for the default (PHANTOM_AGENT_KEY_DEFAULT_DAYS, 90; 0 there = no expiry)
    ip_allowlist: Optional[List[str]] = Field(default=None, max_length=50)  # IPs / CIDRs allowed to use the key

class ServiceAccountPolicyRequest(BaseModel):
    """Used by key rotation and the policy endpoint. Omitted fields are left unchanged."""
    model_config = ConfigDict(extra="forbid")
    expires_in_days: Optional[int] = Field(default=None, ge=1, le=3650)
    clear_expiry: bool = False
    ip_allowlist: Optional[List[str]] = Field(default=None, max_length=50)  # [] removes the restriction

class ServiceAccountKeyResponse(UserResponse):
    api_key: str  # shown once; only a digest is stored

class UserCreateRequest(BaseModel):
    model_config = ConfigDict(extra="allow")  # unknown fields are refused and audited by the endpoint
    confirmation: Optional[StepUpConfirmation] = None
    username: str = Field(min_length=1, max_length=50)
    role: str = Field(default="SOC Analyst", max_length=60)
    mfa_enabled: bool = False

class UserUpdateRequest(BaseModel):
    """Whitelist: role, is_active, compromised_reset_required (+ the confirmation). Any other field is refused
    by the endpoint (and audited), never bound onto the account."""
    model_config = ConfigDict(extra="allow")
    confirmation: Optional[StepUpConfirmation] = None
    role: Optional[str] = Field(default=None, max_length=60)
    is_active: Optional[bool] = None
    compromised_reset_required: Optional[bool] = None

class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    mfa_required: bool = False
    mfa_enrollment_required: bool = False  # policy require_mfa_for_admin: enrol MFA before using the console
    user: UserResponse


# --- RBAC Admin Reporting Schemas ---
class AnalystMetrics(BaseModel):
    analyst_username: str
    role: str
    cases_assigned: int = 0
    cases_resolved: int = 0
    escalated_count: int = 0
    monitored_count: int = 0
    dismissed_count: int = 0
    containment_actions_taken: int = 0
    avg_mttr_seconds: Optional[float] = None  # null means no measured completed response

class AdminReportFilterRequest(BaseModel):
    analyst: Optional[str] = None  # username or "all"
    period: Optional[str] = "month"  # "day", "week", "month", "custom"
    start_date: Optional[str] = None  # YYYY-MM-DD or ISO string
    end_date: Optional[str] = None  # YYYY-MM-DD or ISO string
    last_n: Optional[int] = None  # period "relative": N units back from now
    last_unit: Optional[str] = None  # seconds | minutes | hours | days
    severity: Optional[List[str]] = None  # Critical / High / Medium / Low; empty or "all" = every severity

class AdminReportResponse(BaseModel):
    period: str  # day | week | month | custom | relative
    start_date: str  # exact range start, ISO-8601 aware UTC (inclusive)
    end_date: str  # exact range end, ISO-8601 aware UTC (inclusive)
    timezone: str = "UTC"  # zone start_date/end_date are expressed in; always UTC
    range_mode: str = "preset"  # preset | absolute | relative
    generated_at: Optional[str] = None
    filtered_analyst: Optional[str] = None
    filtered_severities: List[str] = Field(default_factory=list)  # empty = all severities
    severity_breakdown: Dict[str, int] = Field(default_factory=dict)  # cases in the report per severity, most severe first
    total_cases_reviewed: int
    total_containment_actions: int
    containment_by_mode: Dict[str, int] = Field(default_factory=dict)  # live / simulated / skipped / blocked / failed
    average_mttr_seconds: Optional[float] = None  # null when mttr_sample_size == 0; never fabricate zero
    mttr_sample_size: int = 0  # completed playbook executions the average is computed from
    analyst_breakdown: List[AnalystMetrics]
    cases: List[Dict[str, Any]]
    action_logs: List[Dict[str, Any]]


# --- System Configuration Schemas ---
class ConfigItem(BaseModel):
    category: str  # TIP, SIEM, IAM, ITSM, ORCHESTRATION, AGENT
    key_name: str
    key_value: str = ""
    is_secret: Optional[bool] = None  # ignored: secrecy is decided by the server per key
    clear: bool = False  # for secrets, an empty key_value keeps the stored value unless clear is true

class ConfigUpdateRequest(BaseModel):
    configs: List[ConfigItem]

class TestConnectionRequest(BaseModel):
    service_name: str  # virustotal, abuseipdb, otx, threatfox, nvd, wazuh, okta, jira, slack
    category: Optional[str] = None
    # Optional overrides to test credentials before saving them; stored settings are used otherwise.
    api_key: Optional[str] = None
    endpoint_url: Optional[str] = None
    username: Optional[str] = None


# --- Alert Action Decision Schema ---
class AlertDecisionRequest(BaseModel):
    decision: str  # "take_action" | "keep_and_monitor" | "dismiss"
    notes: Optional[str] = None
    analyst_username: Optional[str] = None
    expected_simulation_mode: bool = True


# --- IoC Artifact Schemas ---
class IocArtifactBase(BaseModel):
    artifact_type: str  # IP, Hash, URL, Domain
    value: str
    threat_score: int = 0
    verdict: str = "Unknown"  # Malicious, Suspicious, Clean, Inconclusive, Unknown
    enrichment_status: str = "pending"  # enriched, partial, unavailable, not_configured, pending
    tip_results: Optional[Dict[str, Any]] = None

class IocArtifactCreate(IocArtifactBase):
    alert_id: Optional[int] = None

class IocArtifactResponse(IocArtifactBase):
    artifact_id: int
    alert_id: int
    created_at: datetime
    model_config = ConfigDict(from_attributes=True)


# --- Containment Action Schemas ---
class ContainmentActionBase(BaseModel):
    action_type: str
    status: str = "Executed"
    executed_by: str = "System"
    target: Optional[str] = None
    connector: Optional[str] = None
    execution_mode: Optional[str] = None  # live, simulated, skipped, blocked, failed
    details: Optional[Dict[str, Any]] = None

class ContainmentActionCreate(ContainmentActionBase):
    alert_id: int

class ContainmentActionResponse(ContainmentActionBase):
    action_id: int
    alert_id: int
    timestamp: datetime
    model_config = ConfigDict(from_attributes=True)


# --- Playbook Execution Schemas ---
class PlaybookExecutionBase(BaseModel):
    status: str = "Completed"
    mttr_seconds: float = 0.0

class PlaybookExecutionCreate(PlaybookExecutionBase):
    alert_id: int
    playbook_id: Optional[int] = None

class PlaybookExecutionResponse(PlaybookExecutionBase):
    execution_id: int
    alert_id: int
    playbook_id: Optional[int] = None
    playbook_name: Optional[str] = None
    executed_at: datetime
    model_config = ConfigDict(from_attributes=True)


# --- Incident Report Schemas ---
class IncidentReportResponse(BaseModel):
    report_id: int
    alert_id: int
    pdf_path: str
    generated_at: datetime
    model_config = ConfigDict(from_attributes=True)


# --- Playbook Schemas ---
class PlaybookBase(BaseModel):
    name: str
    target_threat: str
    execution_mode: str = "HOTL"  # HOTL or HITL
    workflow_logic: Any
    is_active: bool = True

class PlaybookCreate(PlaybookBase):
    pass

class PlaybookUpdate(BaseModel):
    name: Optional[str] = None
    target_threat: Optional[str] = None
    execution_mode: Optional[str] = None
    workflow_logic: Optional[Any] = None
    is_active: Optional[bool] = None

class PlaybookResponse(BaseModel):
    playbook_id: int
    name: str
    target_threat: str
    execution_mode: str
    workflow_logic: Any
    is_active: bool
    created_at: datetime
    model_config = ConfigDict(from_attributes=True)


# --- Alert Schemas ---
class AlertBase(BaseModel):
    rule_id: str
    source: str = "Wazuh"
    severity: str  # Critical, High, Medium, Low
    status: str = "New"  # New, Triaged, Contained, Resolved, Closed, Monitoring
    analyst_decision: Optional[str] = None
    assigned_analyst: Optional[str] = None
    resolved_by: Optional[str] = None
    raw_payload: Optional[Dict[str, Any]] = None

class AlertCreate(AlertBase):
    pass

class AlertResponse(AlertBase):
    alert_id: int
    created_at: datetime
    resolved_at: Optional[datetime] = None
    ioc_count: int = 0
    max_threat_score: Optional[int] = 0
    model_config = ConfigDict(from_attributes=True)

class AlertDetailResponse(AlertResponse):
    ingest_sender: Optional[str] = None
    ioc_artifacts: List[IocArtifactResponse] = []
    playbook_executions: List[PlaybookExecutionResponse] = []
    containment_actions: List[ContainmentActionResponse] = []
    incident_reports: List[IncidentReportResponse] = []
    mitre_attack: Optional[Dict[str, Any]] = None
    triage_summary: Optional[str] = None
    simulation_mode: bool = False
    playbook: Optional[Dict[str, Any]] = None
    vulnerability_intel: Optional[Dict[str, Any]] = None
    model_config = ConfigDict(from_attributes=True)


# --- Webhook Schemas ---
class WazuhAlertPayload(BaseModel):
    rule: Optional[Dict[str, Any]] = Field(default_factory=dict)
    agent: Optional[Dict[str, Any]] = Field(default_factory=dict)
    data: Optional[Dict[str, Any]] = Field(default_factory=dict)
    decoder: Optional[Dict[str, Any]] = Field(default_factory=dict)
    timestamp: Optional[str] = None
    full_log: Optional[str] = None
    id: Optional[str] = None
    model_config = ConfigDict(extra="allow")


# --- Metrics Schemas ---
class DashboardMetrics(BaseModel):
    total_alerts: int
    new_alerts: int
    triaged_alerts: int
    contained_alerts: int
    resolved_alerts: int
    unresolved_alerts: int = 0
    review_gates_count: int = 0
    automated_actions: int
    avg_mttr_seconds: float
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
