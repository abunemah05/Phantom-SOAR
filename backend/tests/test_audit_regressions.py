"""Fresh offline regressions for the 25 December audit follow-up."""
from backend.integrations.clamav import interpret_clamscan_exit
from backend.integrations.nvd import _pick_metric
from backend.integrations.tip import ThreatIntelligencePlatform, TipSettings, _provider_result
from backend.routers.config import _tls_failure
from backend.routers.reports import _avg_mttr
import httpx


def test_clamav_exit_codes_keep_detection_clean_and_errors_distinct():
    assert interpret_clamscan_exit(0).to_dict() == {
        "status": "clean", "decisive": True, "detected": False, "exit_code": 0,
        "reason": "ClamAV completed and reported no detection.",
    }
    assert interpret_clamscan_exit(1).detected is True
    for code in (None, 2, 70):
        result = interpret_clamscan_exit(code)
        assert result.status == "error" and result.decisive is False and result.detected is None


def test_nvd_prefers_newest_primary_before_secondary_metrics():
    version, metric = _pick_metric({
        "cvssMetricV40": [{"type": "Secondary", "cvssData": {"baseScore": 9.9}}],
        "cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 7.5}}],
    })
    assert version == "3.1" and metric["cvssData"]["baseScore"] == 7.5

    version, metric = _pick_metric({
        "cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 7.5}}],
        "cvssMetricV40": [{"type": "Primary", "cvssData": {"baseScore": 8.8}}],
    })
    assert version == "4.0" and metric["cvssData"]["baseScore"] == 8.8


def test_no_decisive_intelligence_votes_remains_unknown():
    providers = {
        "virustotal": _provider_result("virustotal", "not_found"),
        "alienvault_otx": _provider_result("alienvault_otx", "not_found"),
        "abuseipdb": _provider_result("abuseipdb", "error", error="offline"),
    }
    result = ThreatIntelligencePlatform._aggregate("IP", "203.0.113.9", providers, TipSettings())
    assert result["verdict"] == "Unknown"
    assert result["consensus"]["evidence_providers"] == []
    assert result["consensus"]["incomplete"] is True
    assert "not evidence" in result["consensus"]["reason"]


def test_tls_hostname_failure_is_classified_without_echoing_the_endpoint():
    request = httpx.Request("GET", "https://secret-host.example/api?token=do-not-echo")
    exc = httpx.ConnectError("certificate verify failed: hostname mismatch", request=request)
    message = _tls_failure(exc)
    assert message == "TLS certificate hostname verification failed. Check that the configured hostname matches the certificate."
    assert "secret-host" not in message and "token" not in message


def test_empty_mttr_sample_is_missing_not_a_fabricated_zero():
    assert _avg_mttr([]) == (None, 0)
