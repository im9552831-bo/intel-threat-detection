
import ipaddress


# ==========================================
# ADVANCED IP INTELLIGENCE ANALYZER
# ==========================================

def analyze_ip(ip_address):

    result = {
        "ip": str(ip_address).strip(),
        "valid": False,
        "version": "Unknown",
        "is_private": False,
        "is_public": False,
        "is_loopback": False,
        "is_reserved": False,
        "is_multicast": False,
        "is_link_local": False,
        "is_unspecified": False,
        "category": "Unknown",
        "severity": "Unknown",
        "risk_score": 0,
        "findings": [],
        "reputation": "Not checked",
        "message": "",
    }

    try:

        # ==================================
        # 1. IP VALIDATION
        # ==================================

        ip = ipaddress.ip_address(result["ip"])

        result["ip"] = str(ip)
        result["valid"] = True
        result["version"] = f"IPv{ip.version}"

        # ==================================
        # 2. IP PROPERTY ANALYSIS
        # ==================================

        result["is_private"] = ip.is_private
        result["is_public"] = ip.is_global
        result["is_loopback"] = ip.is_loopback
        result["is_reserved"] = ip.is_reserved
        result["is_multicast"] = ip.is_multicast
        result["is_link_local"] = ip.is_link_local
        result["is_unspecified"] = ip.is_unspecified

        score = 0
        findings = []

        # ==================================
        # 3. IP CLASSIFICATION
        # ==================================

        if ip.is_loopback:

            category = "Loopback IP"
            severity = "Low"

            findings.append(
                "IP address belongs to the local loopback range."
            )

        elif ip.is_unspecified:

            category = "Unspecified IP"
            severity = "Medium"
            score = 30

            findings.append(
                "IP address represents an unspecified network address."
            )

        elif ip.is_multicast:

            category = "Multicast IP"
            severity = "Medium"
            score = 30

            findings.append(
                "IP address belongs to a multicast range."
            )

        elif ip.is_link_local:

            category = "Link-Local IP"
            severity = "Low"

            findings.append(
                "IP address belongs to a link-local network range."
            )

        elif ip.is_private:

            category = "Private IP"
            severity = "Low"

            findings.append(
                "IP address belongs to a private network range."
            )

        elif ip.is_reserved:

            category = "Reserved IP"
            severity = "Medium"
            score = 30

            findings.append(
                "IP address belongs to a reserved address range."
            )

        elif ip.is_global:

            category = "Public IP"
            severity = "Informational"

            findings.append(
                "IP address is globally reachable according to "
                "the Python IP address classification."
            )

        else:

            category = "Special-Purpose IP"
            severity = "Medium"
            score = 20

            findings.append(
                "IP address belongs to a special-purpose range."
            )

        # ==================================
        # 4. FINAL RESULT
        # ==================================

        result["category"] = category
        result["severity"] = severity
        result["risk_score"] = score
        result["findings"] = findings

        # ==================================
        # 5. REPUTATION STATUS
        # ==================================

        result["reputation"] = (
            "Not checked — external threat intelligence "
            "is not connected yet."
        )

        result["message"] = (
            "IP address analysis completed. "
            "Network classification does not confirm "
            "whether an IP address is malicious."
        )

        return result

    except (ValueError, TypeError, AttributeError):

        result["valid"] = False
        result["category"] = "Invalid IP Address"
        result["severity"] = "Unknown"
        result["risk_score"] = 0

        result["findings"] = [
            "Invalid IPv4 or IPv6 address format."
        ]

        result["reputation"] = "Not checked"

        result["message"] = (
            "IP validation failed. Enter a valid IPv4 or IPv6 address."
        )

        return result
