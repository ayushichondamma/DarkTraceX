from scapy.all import sniff, IP, TCP
from collections import defaultdict
from datetime import datetime
import time
from detection.detector import analyze_activity


# ============================================================
# DARKTRACE X - NETWORK PORT SCAN MONITOR
# ============================================================

# Track unique destination ports contacted by each source IP
scan_tracker = defaultdict(set)

# Prevent repeated alerts for the same source
last_alert = {}

# Number of unique ports required to trigger an alert
PORT_SCAN_THRESHOLD = 10

# Seconds before the same source can trigger another alert
ALERT_COOLDOWN = 30


# ============================================================
# PORT SCAN DETECTION
# ============================================================

def detect_port_scan(packet):

    # Ignore packets without IP
    if not packet.haslayer(IP):
        return

    # Ignore packets without TCP
    if not packet.haslayer(TCP):
        return

    source_ip = packet[IP].src
    destination_ip = packet[IP].dst
    destination_port = packet[TCP].dport

    # --------------------------------------------------------
    # SYN packet = connection attempt
    # SYN flag = 0x02
    # ACK flag = 0x10
    # --------------------------------------------------------

    syn = packet[TCP].flags & 0x02
    ack = packet[TCP].flags & 0x10

    # Detect SYN packets that are not ACK packets
    if syn and not ack:

        # Add destination port to the source's scan history
        scan_tracker[source_ip].add(destination_port)

        # Count unique ports
        port_count = len(scan_tracker[source_ip])

        print(
            f"[MONITOR] {source_ip} -> "
            f"{destination_ip}:{destination_port} "
            f"| SYN | Ports seen: {port_count}"
        )

        # ----------------------------------------------------
        # Check if port scan threshold has been reached
        # ----------------------------------------------------

        if port_count >= PORT_SCAN_THRESHOLD:

            current_time = time.time()

            # Prevent repeated alerts
            if (
                source_ip not in last_alert
                or current_time - last_alert[source_ip] > ALERT_COOLDOWN
            ):

                # Save alert time
                last_alert[source_ip] = current_time

                # ------------------------------------------------
                # PORT SCAN ALERT
                # ------------------------------------------------

                print("\n" + "=" * 60)
                print("🚨 PORT SCAN DETECTED")
                print("=" * 60)
                # HYBRID THREAT DETECTION

                detection_result = analyze_activity(
                    input_data="Suspicious port scanning activity detected"
                )

                print("\nDARKTRACE X HYBRID ANALYSIS")
                print("Status:", detection_result["status"])
                print("Severity:", detection_result["severity"])
                print("Threats:", detection_result["threats"])
                print("Explanation:", detection_result["explanation"])

                print(f"Source IP      : {source_ip}")
                print(f"Destination IP : {destination_ip}")
                print(f"Ports scanned  : {port_count}")
                print("Protocol       : TCP")
                print("Severity       : HIGH")
                print(f"Time           : {datetime.now()}")

                print("=" * 60)
                print()


# ============================================================
# START MONITORING
# ============================================================

def start_monitoring(interface=None):

    print("=" * 60)
    print("🛡️ DARKTRACE X - NETWORK MONITOR")
    print("=" * 60)

    print("Monitoring TCP traffic...")
    print(f"Port scan threshold: {PORT_SCAN_THRESHOLD} ports")
    print("Press CTRL+C to stop.")

    print("=" * 60)

    try:

        sniff(
            iface=interface,
            filter="tcp",
            prn=detect_port_scan,
            store=False
        )

    except PermissionError:

        print("\n❌ Permission denied.")
        print("Run the terminal with administrator/root privileges.")

    except KeyboardInterrupt:

        print("\n\n🛑 Monitoring stopped by user.")

    except Exception as error:

        print(f"\n❌ Monitoring error: {error}")


# ============================================================
# MAIN
# ============================================================

if __name__ == "__main__":

    start_monitoring()