# ============================================================
# DARKTRACE X - WHOIS / IP INTELLIGENCE
# ============================================================

import requests
import ipaddress


def get_whois_info(ip_address):
    """
    Get public IP registration and network information.
    Private/local IPs are handled separately.
    """

    if not ip_address:
        return {
            "success": False,
            "ip": "Unknown",
            "organization": "Unknown",
            "asn": "Unknown",
            "country": "Unknown",
            "isp": "Unknown",
            "domain": "Unknown",
            "message": "No IP address provided."
        }

    ip = str(ip_address).strip()

    # --------------------------------------------------------
    # Validate IP
    # --------------------------------------------------------

    try:
        ip_obj = ipaddress.ip_address(ip)
    except ValueError:
        return {
            "success": False,
            "ip": ip,
            "organization": "Unknown",
            "asn": "Unknown",
            "country": "Unknown",
            "isp": "Unknown",
            "domain": "Unknown",
            "message": "Invalid IP address."
        }

    # --------------------------------------------------------
    # Private IP
    # --------------------------------------------------------

    if ip_obj.is_private or ip_obj.is_loopback:

        return {
            "success": False,
            "ip": ip,
            "organization": "Private Network",
            "asn": "N/A",
            "country": "Local",
            "isp": "N/A",
            "domain": "N/A",
            "message": "WHOIS information is not available for private IP addresses."
        }

    # --------------------------------------------------------
    # Public IP lookup
    # --------------------------------------------------------

    try:

        response = requests.get(
            f"https://ipwho.is/{ip}",
            timeout=30
        )

        response.raise_for_status()

        data = response.json()

        if not data.get("success"):
            return {
                "success": False,
                "ip": ip,
                "organization": "Unknown",
                "asn": "Unknown",
                "country": "Unknown",
                "isp": "Unknown",
                "domain": "Unknown",
                "message": data.get(
                    "message",
                    "IP information unavailable."
                )
            }

        connection = data.get("connection") or {}

        return {
            "success": True,
            "ip": ip,
            "organization": connection.get(
                "org",
                "Unknown"
            ),
            "asn": connection.get(
                "asn",
                "Unknown"
            ),
            "country": data.get(
                "country",
                "Unknown"
            ),
            "isp": connection.get(
                "isp",
                "Unknown"
            ),
            "domain": connection.get(
                "domain",
                "Unknown"
            ),
            "message": "IP information retrieved successfully."
        }

    except requests.exceptions.Timeout:

        return {
            "success": False,
            "ip": ip,
            "organization": "Unknown",
            "asn": "Unknown",
            "country": "Unknown",
            "isp": "Unknown",
            "domain": "Unknown",
            "message": "IP intelligence service timed out."
        }

    except requests.exceptions.RequestException as error:

        print("WHOIS request error:", error)

        return {
            "success": False,
            "ip": ip,
            "organization": "Unknown",
            "asn": "Unknown",
            "country": "Unknown",
            "isp": "Unknown",
            "domain": "Unknown",
            "message": "Unable to contact IP intelligence service."
        }

    except Exception as error:

        print("WHOIS lookup error:", error)

        return {
            "success": False,
            "ip": ip,
            "organization": "Unknown",
            "asn": "Unknown",
            "country": "Unknown",
            "isp": "Unknown",
            "domain": "Unknown",
            "message": "Unexpected error during IP lookup."
        }