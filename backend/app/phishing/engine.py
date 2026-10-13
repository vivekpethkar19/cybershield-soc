from __future__ import annotations

from typing import Any
from urllib.parse import urlparse
import ipaddress
import re


# ============================================================
# PHISHING DETECTION CONFIGURATION
# ============================================================

SUSPICIOUS_TLDS = {
    "zip",
    "mov",
    "click",
    "top",
    "xyz",
    "tk",
    "ml",
    "ga",
    "cf",
}

SUSPICIOUS_KEYWORDS = {
    "login",
    "verify",
    "verification",
    "secure",
    "account",
    "update",
    "password",
    "signin",
    "confirm",
    "wallet",
    "payment",
    "bank",
    "microsoft",
    "google",
    "apple",
    "paypal",
}

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "ow.ly",
}

KNOWN_BRANDS = {
    "microsoft",
    "google",
    "apple",
    "paypal",
}

LEGITIMATE_BRAND_DOMAINS = {
    "microsoft.com",
    "google.com",
    "apple.com",
    "paypal.com",
}


# ============================================================
# URL NORMALIZATION
# ============================================================

def normalize_url(url: str) -> str:
    """
    Normalize a URL so that urlparse() can analyze it consistently.
    """

    url = url.strip()

    if not url:
        return ""

    # Add HTTP scheme when the user enters a domain without one.
    if not re.match(
        r"^[a-zA-Z][a-zA-Z0-9+.-]*://",
        url
    ):
        url = "http://" + url

    return url


# ============================================================
# IP ADDRESS DETECTION
# ============================================================

def is_ip_address(hostname: str) -> bool:
    """
    Return True when the hostname is an IPv4 or IPv6 address.
    """

    if not hostname:
        return False

    try:
        ipaddress.ip_address(hostname)
        return True

    except ValueError:
        return False


# ============================================================
# URL FEATURE EXTRACTION
# ============================================================

def extract_features(url: str) -> dict[str, Any]:
    """
    Extract explainable features from a URL.

    This function does not connect to or interact with
    the target website.
    """

    normalized_url = normalize_url(url)

    parsed = urlparse(normalized_url)

    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""

    hostname_parts = [
        part
        for part in hostname.split(".")
        if part
    ]

    # Determine TLD.
    tld = ""

    if len(hostname_parts) >= 2:
        tld = hostname_parts[-1]

    # Find suspicious keywords.
    keyword_matches = sorted(
        {
            keyword
            for keyword in SUSPICIOUS_KEYWORDS
            if keyword in normalized_url.lower()
        }
    )

    # Detect excessive subdomains.
    suspicious_subdomain = False

    if len(hostname_parts) >= 4:
        suspicious_subdomain = True

    # Detect URL shorteners.
    shortener = hostname in SHORTENER_DOMAINS

    # Detect port safely.
    has_port = False

    try:
        has_port = parsed.port is not None
    except ValueError:
        has_port = True

    features = {
        "normalized_url": normalized_url,
        "scheme": parsed.scheme.lower(),
        "hostname": hostname,
        "tld": tld,
        "path": path,
        "query": query,

        "url_length": len(normalized_url),
        "hostname_length": len(hostname),

        "subdomain_count": max(
            len(hostname_parts) - 2,
            0
        ),

        "is_ip_address": is_ip_address(hostname),

        "has_at_symbol": "@" in normalized_url,

        "has_port": has_port,

        "has_https": parsed.scheme.lower() == "https",

        "keyword_matches": keyword_matches,

        "suspicious_subdomain": suspicious_subdomain,

        "is_url_shortener": shortener,

        "has_punycode": "xn--" in hostname,

        "hyphen_count": hostname.count("-"),
    }

    return features


# ============================================================
# PHISHING URL ANALYSIS
# ============================================================

def analyze_phishing_url(url: str) -> dict[str, Any]:
    """
    Analyze a URL using explainable phishing detection rules.

    This is a defensive heuristic engine.

    It does NOT:
    - exploit websites
    - execute commands
    - download files
    - interact with the target website
    """

    if not isinstance(url, str) or not url.strip():
        raise ValueError(
            "URL must be a non-empty string"
        )

    features = extract_features(url)

    score = 0

    findings: list[dict[str, Any]] = []

    # --------------------------------------------------------
    # Helper function for adding detection findings
    # --------------------------------------------------------

    def add_finding(
        rule_id: str,
        name: str,
        description: str,
        points: int,
        evidence: Any = None,
    ) -> None:

        nonlocal score

        score += points

        finding = {
            "rule_id": rule_id,
            "name": name,
            "description": description,
            "points": points,
        }

        if evidence is not None:
            finding["evidence"] = evidence

        findings.append(finding)

    # ========================================================
    # RULE PHISH-001
    # IP ADDRESS IN URL
    # ========================================================

    if features["is_ip_address"]:

        add_finding(
            "PHISH-001",
            "IP Address URL",
            (
                "The URL uses a raw IP address instead "
                "of a normal domain name."
            ),
            30,
            features["hostname"],
        )

    # ========================================================
    # RULE PHISH-002
    # MISSING HTTPS
    # ========================================================

    if not features["has_https"]:

        add_finding(
            "PHISH-002",
            "Insecure HTTP",
            (
                "The URL does not use HTTPS. "
                "HTTP alone does not prove phishing, "
                "but it increases security risk."
            ),
            10,
            features["scheme"],
        )

    # ========================================================
    # RULE PHISH-003
    # SUSPICIOUS TLD
    # ========================================================

    if features["tld"] in SUSPICIOUS_TLDS:

        add_finding(
            "PHISH-003",
            "Suspicious Top-Level Domain",
            (
                "The domain uses a TLD frequently associated "
                "with suspicious or disposable domains."
            ),
            15,
            features["tld"],
        )

    # ========================================================
    # RULE PHISH-004
    # EXCESSIVE SUBDOMAINS
    # ========================================================

    if features["suspicious_subdomain"]:

        add_finding(
            "PHISH-004",
            "Excessive Subdomains",
            (
                "The hostname contains an unusually large "
                "number of subdomain levels."
            ),
            15,
            features["subdomain_count"],
        )

    # ========================================================
    # RULE PHISH-005
    # SUSPICIOUS KEYWORDS
    # ========================================================

    if features["keyword_matches"]:

        keyword_count = len(
            features["keyword_matches"]
        )

        # A single common keyword such as "login"
        # is NOT sufficient evidence of phishing.
        if keyword_count == 1:

            points = 0

        elif keyword_count == 2:

            points = 5

        else:

            points = min(
                20,
                keyword_count * 5
            )

        if points > 0:

            add_finding(
                "PHISH-005",
                "Suspicious URL Keywords",
                (
                    "The URL contains multiple keywords "
                    "commonly associated with credential "
                    "theft or account impersonation."
                ),
                points,
                features["keyword_matches"],
            )

    # ========================================================
    # RULE PHISH-006
    # @ SYMBOL / URL OBFUSCATION
    # ========================================================

    if features["has_at_symbol"]:

        add_finding(
            "PHISH-006",
            "URL Obfuscation",
            (
                "The URL contains an @ symbol, which can "
                "be used to obscure the actual destination."
            ),
            20,
            "@",
        )

    # ========================================================
    # RULE PHISH-007
    # PUNYCODE
    # ========================================================

    if features["has_punycode"]:

        add_finding(
            "PHISH-007",
            "Punycode Domain",
            (
                "The hostname contains punycode, which can "
                "be used in internationalized-domain "
                "impersonation attacks."
            ),
            20,
            features["hostname"],
        )

    # ========================================================
    # RULE PHISH-008
    # VERY LONG URL
    # ========================================================

    if features["url_length"] > 150:

        add_finding(
            "PHISH-008",
            "Unusually Long URL",
            (
                "The URL is unusually long and may contain "
                "obfuscation or excessive tracking parameters."
            ),
            10,
            features["url_length"],
        )

    # ========================================================
    # RULE PHISH-009
    # URL SHORTENER
    # ========================================================

    if features["is_url_shortener"]:

        add_finding(
            "PHISH-009",
            "URL Shortener",
            (
                "The URL uses a shortening service that "
                "hides the final destination."
            ),
            15,
            features["hostname"],
        )

    # ========================================================
    # RULE PHISH-010
    # EXCESSIVE HYPHENS
    # ========================================================

    if features["hyphen_count"] >= 3:

        add_finding(
            "PHISH-010",
            "Multiple Domain Hyphens",
            (
                "The hostname contains multiple hyphens, "
                "which can be a signal of impersonation-style "
                "domains."
            ),
            10,
            features["hyphen_count"],
        )

    # ========================================================
    # RULE PHISH-011
    # BRAND IMPERSONATION
    # ========================================================

    brand_matches = sorted(
        brand
        for brand in KNOWN_BRANDS
        if brand in features["hostname"]
    )

    if brand_matches:

        hostname = features["hostname"]

        is_legitimate_brand_domain = any(
            hostname == domain
            or hostname.endswith("." + domain)
            for domain in LEGITIMATE_BRAND_DOMAINS
        )

        if not is_legitimate_brand_domain:

            add_finding(
                "PHISH-011",
                "Possible Brand Impersonation",
                (
                    "A well-known brand name appears in the "
                    "hostname without using the corresponding "
                    "legitimate domain."
                ),
                25,
                brand_matches,
            )

    # ========================================================
    # FINAL SCORE
    # ========================================================

    score = min(
        score,
        100
    )

    # ========================================================
    # CLASSIFICATION
    # ========================================================

    if score >= 70:

        classification = "malicious"
        risk_level = "critical"

    elif score >= 50:

        classification = "high_risk"
        risk_level = "high"

    elif score >= 25:

        classification = "suspicious"
        risk_level = "medium"

    else:

        classification = "likely_safe"
        risk_level = "low"

    # ========================================================
    # FINAL RESULT
    # ========================================================

    return {
        "url": url,

        "classification": classification,

        "risk_level": risk_level,

        "risk_score": score,

        "finding_count": len(findings),

        "findings": findings,

        "features": features,
    }