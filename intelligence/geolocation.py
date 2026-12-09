# ============================================================
# DARKTRACE X - IP GEOLOCATION
# ============================================================

import requests
import ipaddress


def get_geolocation(ip_address):
    """
    Get approximate geographic information for an IP address.
    """

    # --------------------------------------------------------
    # Check if IP was provided
    # --------------------------------------------------------

    if not ip_address:
        return {
            "success": False,
            "ip": "Unknown",
            "country": "Unknown",
            "region": "Unknown",
            "city": "Unknown",
            "latitude": None,
            "longitude": None,
            "isp": "Unknown",
            "message": "No IP address provided."
        }

    ip = str(ip_address).strip()

    # --------------------------------------------------------
    # Validate IP address
    # --------------------------------------------------------

    try:
        ip_obj = ipaddress.ip_address(ip)

    except ValueError:

        return {
            "success": False,
            "ip": ip,
            "country": "Unknown",
            "region": "Unknown",
            "city": "Unknown",
            "latitude": None,
            "longitude": None,
            "isp": "Unknown",
            "message": "Invalid IP address."
        }

    # --------------------------------------------------------
    # Private / local IP
    # --------------------------------------------------------

    if ip_obj.is_private or ip_obj.is_loopback:

        return {
            "success": False,
            "ip": ip,
            "country": "Private Network",
            "region": "Local Network",
            "city": "Local",
            "latitude": None,
            "longitude": None,
            "isp": "Private IP",
            "message": "Private IP address cannot be publicly geolocated."
        }

    # --------------------------------------------------------
    # Public IP geolocation
    # --------------------------------------------------------

    try:

        url = f"https://ipwho.is/{ip}"

        response = requests.get(
            url,
            timeout=30
        )

        response.raise_for_status()

        data = response.json()

        # ----------------------------------------------------
        # Service returned an unsuccessful response
        # ----------------------------------------------------

        if not data.get("success", False):

            return {
                "success": False,
                "ip": ip,
                "country": "Unknown",
                "region": "Unknown",
                "city": "Unknown",
                "latitude": None,
                "longitude": None,
                "isp": "Unknown",
                "message": data.get(
                    "message",
                    "Unable to locate IP."
                )
            }

        # ----------------------------------------------------
        # Connection information
        # ----------------------------------------------------

        connection = data.get("connection") or {}

        # ----------------------------------------------------
        # Return intelligence
        # ----------------------------------------------------

        return {
            "success": True,
            "ip": ip,

            "country": data.get(
                "country",
                "Unknown"
            ),

            "region": data.get(
                "region",
                "Unknown"
            ),

            "city": data.get(
                "city",
                "Unknown"
            ),

            "latitude": data.get(
                "latitude"
            ),

            "longitude": data.get(
                "longitude"
            ),

            "isp": connection.get(
                "isp",
                "Unknown"
            ),

            "message": "IP location retrieved successfully."
        }

    # --------------------------------------------------------
    # Timeout
    # --------------------------------------------------------

    except requests.exceptions.Timeout:

        return {
            "success": False,
            "ip": ip,
            "country": "Unknown",
            "region": "Unknown",
            "city": "Unknown",
            "latitude": None,
            "longitude": None,
            "isp": "Unknown",
            "message": "Geolocation service timed out."
        }

    # --------------------------------------------------------
    # Request error
    # --------------------------------------------------------

    except requests.exceptions.RequestException as error:

        print("Geolocation request error:", error)

        return {
            "success": False,
            "ip": ip,
            "country": "Unknown",
            "region": "Unknown",
            "city": "Unknown",
            "latitude": None,
            "longitude": None,
            "isp": "Unknown",
            "message": "Unable to contact geolocation service."
        }

    # --------------------------------------------------------
    # Unexpected error
    # --------------------------------------------------------

    except Exception as error:

        print("Geolocation error:", error)

        return {
            "success": False,
            "ip": ip,
            "country": "Unknown",
            "region": "Unknown",
            "city": "Unknown",
            "latitude": None,
            "longitude": None,
            "isp": "Unknown",
            "message": "Unexpected geolocation error."
        }