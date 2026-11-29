
import os
import requests
from dotenv import load_dotenv
load_dotenv()

VIRUSTOTAL_API_URL = "https://www.virustotal.com/api/v3"


def get_api_key():
    """Read VirusTotal API key from environment variables."""
    return os.getenv("VIRUSTOTAL_API_KEY")


def check_ip_reputation(ip_address):
    """Check an IP address using VirusTotal."""

    api_key = get_api_key()

    if not api_key:
        return {
            "success": False,
            "status": "Not Configured",
            "message": "VirusTotal API key is not configured."
        }

    url = f"{VIRUSTOTAL_API_URL}/ip_addresses/{ip_address}"

    headers = {
        "x-apikey": api_key
    }

    try:
        response = requests.get(
            url,
            headers=headers,
            timeout=15
        )

        if response.status_code == 404:
            return {
                "success": False,
                "status": "Not Found",
                "message": "No VirusTotal record found for this IP."
            }

        if response.status_code == 401:
            return {
                "success": False,
                "status": "Authentication Error",
                "message": "Invalid VirusTotal API key."
            }

        if response.status_code == 429:
            return {
                "success": False,
                "status": "Rate Limited",
                "message": "VirusTotal request limit reached."
            }

        response.raise_for_status()

        data = response.json()
        attributes = data["data"]["attributes"]
        stats = attributes.get("last_analysis_stats", {})

        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        harmless = stats.get("harmless", 0)
        undetected = stats.get("undetected", 0)

        if malicious > 0:
            status = "Malicious"
        elif suspicious > 0:
            status = "Suspicious"
        else:
            status = "No Malicious Detections"

        return {
            "success": True,
            "status": status,
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
            "total_engines": sum(stats.values()),
            "message": "VirusTotal IP reputation lookup completed."
        }

    except requests.exceptions.Timeout:
        return {
            "success": False,
            "status": "Timeout",
            "message": "VirusTotal request timed out."
        }

    except requests.exceptions.RequestException:
        return {
            "success": False,
            "status": "Connection Error",
            "message": "Unable to connect to VirusTotal."
        }

    except (KeyError, TypeError, ValueError):
        return {
            "success": False,
            "status": "Invalid Response",
            "message": "Unexpected VirusTotal response."
        }


def check_url_reputation(url):
    """Check an existing URL analysis in VirusTotal."""

    api_key = get_api_key()

    if not api_key:
        return {
            "success": False,
            "status": "Not Configured",
            "message": "VirusTotal API key is not configured."
        }

    import base64

    url_id = base64.urlsafe_b64encode(
        url.encode("utf-8")
    ).decode("utf-8").rstrip("=")

    endpoint = f"{VIRUSTOTAL_API_URL}/urls/{url_id}"

    headers = {
        "x-apikey": api_key
    }

    try:
        response = requests.get(
            endpoint,
            headers=headers,
            timeout=15
        )

        if response.status_code == 404:
            return {
                "success": False,
                "status": "Not Found",
                "message": "No existing URL analysis found."
            }

        if response.status_code == 401:
            return {
                "success": False,
                "status": "Authentication Error",
                "message": "Invalid VirusTotal API key."
            }

        if response.status_code == 429:
            return {
                "success": False,
                "status": "Rate Limited",
                "message": "VirusTotal request limit reached."
            }

        response.raise_for_status()

        data = response.json()
        attributes = data["data"]["attributes"]
        stats = attributes.get("last_analysis_stats", {})

        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        harmless = stats.get("harmless", 0)
        undetected = stats.get("undetected", 0)

        if malicious > 0:
            status = "Malicious"
        elif suspicious > 0:
            status = "Suspicious"
        else:
            status = "No Malicious Detections"

        return {
            "success": True,
            "status": status,
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
            "total_engines": sum(stats.values()),
            "message": "VirusTotal URL reputation lookup completed."
        }

    except requests.exceptions.Timeout:
        return {
            "success": False,
            "status": "Timeout",
            "message": "VirusTotal request timed out."
        }

    except requests.exceptions.RequestException:
        return {
            "success": False,
            "status": "Connection Error",
            "message": "Unable to connect to VirusTotal."
        }

    except (KeyError, TypeError, ValueError):
        return {
            "success": False,
            "status": "Invalid Response",
            "message": "Unexpected VirusTotal response."
        }
