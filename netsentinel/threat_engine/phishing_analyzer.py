"""
NetSentinel - Email & Login Phishing Analyzer

Provides explainable risk scoring for suspicious emails (SPF/DKIM/DMARC,
sender/reply-to mismatch, IP-literal or punycode URLs, credential-harvesting
lures) and anomalous authentication attempts (impossible travel, MFA failures,
new-device foreign logins).
"""

from __future__ import annotations

import ipaddress
import re
from typing import List, Optional
from urllib.parse import urlparse

from pydantic import BaseModel, Field

from netsentinel.threat_engine.threat_intel import threat_intel_service

_URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)

_URGENCY_KEYWORDS = (
    "verify your account",
    "suspended",
    "urgent action required",
    "password expires",
    "reset your password",
    "confirm your identity",
    "unusual sign-in",
    "wire transfer",
    "invoice attached",
    "security alert",
)

_HIGH_RISK_TLDS = (".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".click", ".zip")
_SHORTENER_DOMAINS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd"}


def _extract_domain(addr_or_url: Optional[str]) -> Optional[str]:
    if not addr_or_url:
        return None
    s = addr_or_url.strip().lower()
    if "@" in s and "://" not in s:
        return s.split("@", 1)[1].strip("> ")
    parsed = urlparse(s if "://" in s else f"http://{s}")
    host = (parsed.hostname or "").lower()
    return host or None


def _is_ip_host(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


class PhishingEmailRequest(BaseModel):
    sender: str = ""
    reply_to: Optional[str] = None
    subject: str = ""
    body: str = ""
    urls: List[str] = Field(default_factory=list)
    spf_pass: Optional[bool] = None
    dkim_pass: Optional[bool] = None
    dmarc_pass: Optional[bool] = None
    source_ip: str = "0.0.0.0"
    ingest: bool = False


class LoginAnomalyRequest(BaseModel):
    username: str
    source_ip: str = "0.0.0.0"
    user_agent: str = ""
    failed_attempts: int = Field(default=0, ge=0)
    country: Optional[str] = None
    expected_countries: List[str] = Field(default_factory=list)
    is_new_device: bool = False
    impossible_travel: bool = False
    mfa_failed: bool = False
    ingest: bool = False


class PhishingAnalysisResult(BaseModel):
    analysis_type: str
    verdict: str  # BENIGN, SUSPICIOUS, PHISHING
    risk_score: float
    confidence: float
    recommended_category: str
    indicators: List[str] = Field(default_factory=list)
    extracted_domains: List[str] = Field(default_factory=list)


class PhishingAnalyzer:
    """Explainable email & login phishing detector."""

    def analyze_email(self, req: PhishingEmailRequest) -> PhishingAnalysisResult:
        score = 0.0
        indicators: List[str] = []

        sender_domain = _extract_domain(req.sender)
        reply_domain = _extract_domain(req.reply_to)
        if sender_domain and reply_domain and sender_domain != reply_domain:
            score += 25.0
            indicators.append(f"Sender/Reply-To domain mismatch ({sender_domain} != {reply_domain})")

        if req.spf_pass is False:
            score += 18.0
            indicators.append("SPF authentication failed")
        if req.dkim_pass is False:
            score += 15.0
            indicators.append("DKIM signature verification failed")
        if req.dmarc_pass is False:
            score += 18.0
            indicators.append("DMARC policy check failed")

        text_blob = f"{req.subject}\n{req.body}".lower()
        matched_lures = [kw for kw in _URGENCY_KEYWORDS if kw in text_blob]
        if matched_lures:
            score += min(25.0, 10.0 + 5.0 * len(matched_lures))
            indicators.append(f"Phishing lure phrases detected: {', '.join(matched_lures[:4])}")

        urls = list(req.urls) + _URL_RE.findall(req.body or "")
        domains: List[str] = []
        for url in urls:
            host = _extract_domain(url)
            if not host:
                continue
            if host not in domains:
                domains.append(host)
            if _is_ip_host(host):
                score += 25.0
                indicators.append(f"IP-literal URL detected ({host})")
            if host.startswith("xn--") or ".xn--" in host:
                score += 20.0
                indicators.append(f"Punycode/IDN homograph domain ({host})")
            if host in _SHORTENER_DOMAINS:
                score += 10.0
                indicators.append(f"URL shortener obscures destination ({host})")
            if any(host.endswith(tld) for tld in _HIGH_RISK_TLDS):
                score += 12.0
                indicators.append(f"High-risk TLD in URL ({host})")
            intel = threat_intel_service.check_indicator(host)
            if intel and intel.get("is_valid"):
                score += 35.0
                indicators.append(f"Threat-intel match on URL domain ({host})")

        bounded = min(100.0, round(score, 2))
        verdict = "PHISHING" if bounded >= 60.0 else ("SUSPICIOUS" if bounded >= 30.0 else "BENIGN")
        confidence = round(min(0.98, 0.55 + 0.08 * len(indicators)), 2)

        return PhishingAnalysisResult(
            analysis_type="EMAIL",
            verdict=verdict,
            risk_score=bounded,
            confidence=confidence,
            recommended_category="PHISHING_EMAIL",
            indicators=indicators,
            extracted_domains=domains,
        )

    def analyze_login(self, req: LoginAnomalyRequest) -> PhishingAnalysisResult:
        score = 0.0
        indicators: List[str] = []

        if req.impossible_travel:
            score += 40.0
            indicators.append("Impossible travel velocity between consecutive logins")
        if req.mfa_failed:
            score += 25.0
            indicators.append("MFA challenge failed or bypassed attempt")
        if req.failed_attempts >= 5:
            score += min(30.0, 15.0 + (req.failed_attempts - 5) * 2.0)
            indicators.append(f"Repeated failed login attempts ({req.failed_attempts})")
        if req.is_new_device:
            score += 12.0
            indicators.append("Login from unrecognized device fingerprint")
        if req.country and req.expected_countries:
            norm_expected = {c.strip().upper() for c in req.expected_countries}
            if req.country.strip().upper() not in norm_expected:
                score += 20.0
                indicators.append(f"Unexpected login country ({req.country.upper()})")
        ua_low = (req.user_agent or "").lower()
        if any(tool in ua_low for tool in ("python-requests", "curl/", "hydra", "sqlmap")):
            score += 15.0
            indicators.append(f"Automated client User-Agent ({req.user_agent})")

        bounded = min(100.0, round(score, 2))
        verdict = "PHISHING" if bounded >= 60.0 else ("SUSPICIOUS" if bounded >= 30.0 else "BENIGN")
        confidence = round(min(0.98, 0.55 + 0.09 * len(indicators)), 2)

        return PhishingAnalysisResult(
            analysis_type="LOGIN",
            verdict=verdict,
            risk_score=bounded,
            confidence=confidence,
            recommended_category="SUSPICIOUS_LOGIN",
            indicators=indicators,
            extracted_domains=[],
        )


phishing_analyzer = PhishingAnalyzer()
