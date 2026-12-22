"""Unit and CLI tests for Email & Login Phishing Analysis."""

from __future__ import annotations

import json
import pytest
from click.testing import CliRunner

from netsentinel.cli.main import cli
from netsentinel.threat_engine.phishing_analyzer import (
    LoginAnomalyRequest,
    PhishingEmailRequest,
    phishing_analyzer,
)


@pytest.mark.unit
def test_email_phishing_detection_and_benign() -> None:
    benign = phishing_analyzer.analyze_email(
        PhishingEmailRequest(
            sender="notifications@example.org",
            reply_to="notifications@example.org",
            subject="Weekly digest",
            body="Here is your weekly summary.",
            spf_pass=True,
            dkim_pass=True,
            dmarc_pass=True,
        )
    )
    assert benign.verdict == "BENIGN"
    assert benign.risk_score == 0.0

    phish = phishing_analyzer.analyze_email(
        PhishingEmailRequest(
            sender="security@trusted-bank.com",
            reply_to="attacker@evil-domain.xyz",
            subject="Urgent action required: verify your account",
            body="Your account is suspended. Click http://198.51.100.25/login now.",
            spf_pass=False,
            dkim_pass=False,
            dmarc_pass=False,
        )
    )
    assert phish.verdict == "PHISHING"
    assert phish.risk_score >= 60.0
    assert phish.recommended_category == "PHISHING_EMAIL"
    assert "198.51.100.25" in phish.extracted_domains


@pytest.mark.unit
def test_login_phishing_anomaly_detection() -> None:
    res = phishing_analyzer.analyze_login(
        LoginAnomalyRequest(
            username="admin",
            source_ip="203.0.113.77",
            user_agent="python-requests/2.31.0",
            failed_attempts=8,
            country="RU",
            expected_countries=["IN", "US"],
            is_new_device=True,
            impossible_travel=True,
            mfa_failed=True,
        )
    )
    assert res.verdict == "PHISHING"
    assert res.risk_score >= 60.0
    assert res.recommended_category == "SUSPICIOUS_LOGIN"
    assert len(res.indicators) >= 4


@pytest.mark.e2e
def test_cli_threats_analyze_phishing() -> None:
    runner = CliRunner()
    res = runner.invoke(
        cli,
        [
            "threats",
            "analyze-phishing",
            "--sender",
            "alerts@corp.com",
            "--reply-to",
            "steal@fake.xyz",
            "--subject",
            "Urgent action required",
            "--body",
            "Verify your account at http://203.0.113.99/login",
            "--spf-fail",
            "--json",
        ],
    )
    assert res.exit_code == 0
    data = json.loads(res.output)
    assert data["analysis"]["verdict"] == "PHISHING"
    assert data["analysis"]["risk_score"] >= 60.0
