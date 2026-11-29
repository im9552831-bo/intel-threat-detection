
import ipaddress
import re
from urllib.parse import urlparse


def validate_ioc(indicator_type, value):

    value = value.strip()

    if not value:
        return False, "Indicator value cannot be empty."

    # 1. IP ADDRESS VALIDATION
    if indicator_type == "IP":
        try:
            ipaddress.ip_address(value)
            return True, "Valid IP address."

        except ValueError:
            return False, "Invalid IPv4 or IPv6 address."

    # 2. URL VALIDATION
    elif indicator_type == "URL":
        try:
            parsed = urlparse(value)

            if (
                parsed.scheme not in ["http", "https"]
                or not parsed.hostname
                or any(char.isspace() for char in value)
                or parsed.username is not None
                or parsed.password is not None
            ):
                return False, "Please enter a valid HTTP or HTTPS URL."

            return True, "Valid URL."

        except ValueError:
            return False, "Invalid URL format."

    # 3. DOMAIN VALIDATION
    elif indicator_type == "DOMAIN":

        domain = value.lower().rstrip(".")

        if len(domain) > 253:
            return False, "Domain name is too long."

        labels = domain.split(".")

        if len(labels) < 2:
            return False, "Enter a complete domain name."

        label_pattern = re.compile(
            r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
        )

        if not all(label_pattern.fullmatch(label) for label in labels):
            return False, "Invalid domain name format."

        if not re.fullmatch(r"[a-z]{2,63}", labels[-1]):
            return False, "Invalid domain extension."

        return True, "Valid domain."

    # 4. SHA-256 HASH VALIDATION
    elif indicator_type == "HASH":

        if not re.fullmatch(r"[a-fA-F0-9]{64}", value):
            return False, (
                "SHA-256 hash must contain exactly "
                "64 hexadecimal characters."
            )

        return True, "Valid SHA-256 hash."

    return False, "Unsupported indicator type."
