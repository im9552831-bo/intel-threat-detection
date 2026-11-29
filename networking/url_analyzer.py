
import re
import ipaddress
from urllib.parse import urlparse


# ==========================================
# URL THREAT DETECTION ENGINE
# ==========================================

SUSPICIOUS_KEYWORDS = [
    "login",
    "verify",
    "account",
    "secure",
    "update",
    "password",
    "banking",
    "confirm",
    "wallet",
    "signin",
    "reset",
    "credential",
]

SUSPICIOUS_EXTENSIONS = [
    ".exe",
    ".scr",
    ".bat",
    ".cmd",
    ".msi",
    ".zip",
    ".rar",
    ".apk",
    ".dll",
]

MAX_URL_LENGTH = 2048


def analyze_url(url):

    url = str(url).strip()

    result = {
        "url": url,
        "valid": False,
        "risk_score": 0,
        "severity": "Unknown",
        "findings": [],
        "message": "",
    }

    score = 0

    try:

        # ==================================
        # 1. URL VALIDATION
        # ==================================

        if not url or len(url) > MAX_URL_LENGTH:

            result["findings"].append(
                "URL is empty or exceeds the maximum allowed length."
            )
            result["message"] = "URL validation failed."
            return result

        if any(char.isspace() for char in url):

            result["findings"].append(
                "URL contains whitespace characters."
            )
            result["message"] = "Invalid URL format."
            return result

        parsed = urlparse(url)

        if (
            parsed.scheme.lower() not in ("http", "https")
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
        ):

            result["findings"].append(
                "Invalid or unsupported URL format."
            )
            result["message"] = "URL validation failed."
            return result

        hostname = parsed.hostname.lower()

        # Validate port syntax
        parsed.port

        # Basic hostname validation
        if not hostname or len(hostname) > 253:

            result["findings"].append(
                "Invalid hostname."
            )
            result["message"] = "Hostname validation failed."
            return result

        result["valid"] = True

        # ==================================
        # 2. HTTP SECURITY CHECK
        # ==================================

        if parsed.scheme.lower() == "http":

            score += 15

            result["findings"].append(
                "Uses unencrypted HTTP instead of HTTPS."
            )

        # ==================================
        # 3. IP ADDRESS DETECTION
        # ==================================

        try:

            ip_address = ipaddress.ip_address(hostname)

            score += 20

            result["findings"].append(
                "URL uses an IP address instead of a domain name."
            )

            if ip_address.is_private or ip_address.is_loopback:

                score += 5

                result["findings"].append(
                    "URL points to a private or loopback IP address."
                )

        except ValueError:

            # Not an IP address; continue domain analysis

            # ==================================
            # 4. DOMAIN STRUCTURE ANALYSIS
            # ==================================

            if len(hostname.split(".")) > 3:

                score += 15

                result["findings"].append(
                    "Contains an unusually long subdomain structure."
                )

            # Detect internationalized domain encoding
            if "xn--" in hostname:

                score += 10

                result["findings"].append(
                    "Domain contains internationalized characters."
                )

        # ==================================
        # 5. SUSPICIOUS KEYWORD ANALYSIS
        # ==================================

        url_lower = url.lower()

        matched_keywords = [
            keyword
            for keyword in SUSPICIOUS_KEYWORDS
            if keyword in url_lower
        ]

        if matched_keywords:

            keyword_score = min(
                len(matched_keywords) * 10,
                30
            )

            score += keyword_score

            result["findings"].append(
                "Sensitive-looking keywords detected: "
                + ", ".join(matched_keywords)
            )

        # ==================================
        # 6. URL LENGTH ANALYSIS
        # ==================================

        if len(url) > 100:

            score += 10

            result["findings"].append(
                "Unusually long URL detected."
            )

        # ==================================
        # 7. FILE EXTENSION ANALYSIS
        # ==================================

        if parsed.path.lower().endswith(
            tuple(SUSPICIOUS_EXTENSIONS)
        ):

            score += 20

            result["findings"].append(
                "URL points to an executable or archive file."
            )

        # ==================================
        # 8. SPECIAL CHARACTER ANALYSIS
        # ==================================

        if "%" in parsed.path:

            if re.search(r"%[0-9a-fA-F]{2}", parsed.path):

                score += 5

                result["findings"].append(
                    "URL path contains percent-encoded characters."
                )

        # ==================================
        # 9. FINAL RISK SCORE
        # ==================================

        score = min(score, 100)

        result["risk_score"] = score

        # ==================================
        # 10. THREAT CLASSIFICATION
        # ==================================

        if score >= 80:

            result["severity"] = "Critical"

        elif score >= 60:

            result["severity"] = "High"

        elif score >= 30:

            result["severity"] = "Medium"

        elif score > 0:

            result["severity"] = "Low"

        else:

            result["severity"] = "Informational"

            result["findings"].append(
                "No configured suspicious URL patterns detected."
            )

        # ==================================
        # 11. ANALYSIS MESSAGE
        # ==================================

        result["message"] = (
            "URL heuristic analysis completed. "
            "This score is an indicator-based assessment, "
            "not a confirmed malicious verdict."
        )

        return result

    except ValueError:

        result["valid"] = False

        result["findings"].append(
            "Invalid URL hostname or port."
        )

        result["message"] = "URL validation failed."

        return result
