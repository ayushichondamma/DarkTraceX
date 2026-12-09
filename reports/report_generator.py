import os
import sys
import json
from datetime import datetime

# Add the main DarkTracex project folder to Python's search path
PROJECT_ROOT = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from db import (
    get_threat_logs,
    get_devices,
    get_threat_statistics,
    get_mitigation_logs
)
import os
import json
from datetime import datetime

from db import (
    get_threat_logs,
    get_devices,
    get_threat_statistics,
    get_mitigation_logs
)


# ============================================================
# DARKTRACE X - SECURITY REPORT GENERATOR
# ============================================================

def safe_list(data):
    """
    Convert database results into a list safely.
    """
    if data is None:
        return []

    if isinstance(data, list):
        return data

    try:
        return list(data)
    except Exception:
        return []


def get_value(item, key, default="N/A"):
    """
    Safely get a value from dictionary or database tuple.
    """
    if isinstance(item, dict):
        return item.get(key, default)

    return default


def calculate_severity_counts(threats):
    """
    Calculate threat severity statistics.
    """

    counts = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0
    }

    for threat in threats:

        severity = get_value(threat, "severity", "LOW")

        if severity is None:
            severity = "LOW"

        severity = str(severity).upper()

        if severity in counts:
            counts[severity] += 1

    return counts


def calculate_risk_score(counts):
    """
    Calculate a simple risk score.
    """

    score = (
        counts["CRITICAL"] * 25
        + counts["HIGH"] * 15
        + counts["MEDIUM"] * 8
        + counts["LOW"] * 2
    )

    return min(score, 100)


def get_risk_level(score):

    if score >= 80:
        return "CRITICAL"

    if score >= 60:
        return "HIGH"

    if score >= 30:
        return "MEDIUM"

    return "LOW"


def generate_security_report():

    print()
    print("==============================================")
    print("        DARKTRACE X SECURITY REPORT")
    print("==============================================")
    print()

    print("[1/6] Connecting to database...")

    try:
        threats = safe_list(get_threat_logs())
        devices = safe_list(get_devices())
        statistics = get_threat_statistics()
        mitigation_logs = safe_list(get_mitigation_logs())

        print("      Database connection successful.")

    except Exception as error:

        print()
        print("ERROR: Unable to read data from database.")
        print("Reason:", error)
        print()

        return None


    # --------------------------------------------------------
    # THREAT ANALYSIS
    # --------------------------------------------------------

    print("[2/6] Analysing security threats...")

    severity_counts = calculate_severity_counts(threats)

    total_threats = len(threats)
    total_devices = len(devices)
    total_mitigations = len(mitigation_logs)

    risk_score = calculate_risk_score(severity_counts)
    risk_level = get_risk_level(risk_score)

    print("      Total threats :", total_threats)
    print("      Critical      :", severity_counts["CRITICAL"])
    print("      High          :", severity_counts["HIGH"])
    print("      Medium        :", severity_counts["MEDIUM"])
    print("      Low           :", severity_counts["LOW"])
    print("      Risk score    :", risk_score)
    print("      Risk level    :", risk_level)


    # --------------------------------------------------------
    # RECOMMENDATION
    # --------------------------------------------------------

    print("[3/6] Generating security recommendations...")

    if risk_level == "CRITICAL":

        recommendation = (
            "Immediately isolate affected systems, investigate "
            "source IP addresses, contain active threats and "
            "initiate incident response procedures."
        )

    elif risk_level == "HIGH":

        recommendation = (
            "Investigate high-risk threats, review source IP "
            "addresses, strengthen firewall rules and monitor "
            "affected systems closely."
        )

    elif risk_level == "MEDIUM":

        recommendation = (
            "Review medium-risk events, verify affected devices "
            "and continue monitoring the security environment."
        )

    else:

        recommendation = (
            "Security environment is currently stable. "
            "Continue continuous monitoring and routine security checks."
        )


    # --------------------------------------------------------
    # REPORT DATA
    # --------------------------------------------------------

    print("[4/6] Preparing report data...")

    report_data = {

        "system": "DarkTrace X",

        "generated_at": datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        ),

        "summary": {

            "total_threats": total_threats,

            "critical": severity_counts["CRITICAL"],

            "high": severity_counts["HIGH"],

            "medium": severity_counts["MEDIUM"],

            "low": severity_counts["LOW"],

            "protected_devices": total_devices,

            "mitigation_actions": total_mitigations,

            "risk_score": risk_score,

            "risk_level": risk_level

        },

        "recommendation": recommendation,

        "threat_statistics": statistics,

        "threats": threats,

        "devices": devices,

        "mitigation_logs": mitigation_logs

    }


    # --------------------------------------------------------
    # CREATE REPORT FOLDER
    # --------------------------------------------------------

    print("[5/6] Creating report files...")

    project_root = os.path.dirname(
        os.path.dirname(os.path.abspath(__file__))
    )

    report_folder = os.path.join(
        project_root,
        "reports",
        "generated"
    )

    os.makedirs(
        report_folder,
        exist_ok=True
    )


    timestamp = datetime.now().strftime(
        "%Y%m%d_%H%M%S"
    )


    # --------------------------------------------------------
    # JSON REPORT
    # --------------------------------------------------------

    json_filename = (
        f"darktracex_security_report_{timestamp}.json"
    )

    json_path = os.path.join(
        report_folder,
        json_filename
    )


    with open(
        json_path,
        "w",
        encoding="utf-8"
    ) as json_file:

        json.dump(
            report_data,
            json_file,
            indent=4,
            default=str
        )


    # --------------------------------------------------------
    # HTML REPORT
    # --------------------------------------------------------

    html_filename = (
        f"darktracex_security_report_{timestamp}.html"
    )

    html_path = os.path.join(
        report_folder,
        html_filename
    )


    html = f"""
<!DOCTYPE html>

<html>

<head>

<meta charset="UTF-8">

<title>DarkTrace X Security Report</title>

<style>

body {{
    margin: 0;
    padding: 0;
    font-family: Arial, Helvetica, sans-serif;
    background: #0b1220;
    color: #ffffff;
}}

.container {{
    width: 90%;
    max-width: 1200px;
    margin: 40px auto;
}}

.header {{
    background: #111827;
    padding: 30px;
    border-radius: 12px;
    border: 1px solid #263244;
}}

.header h1 {{
    margin: 0;
    font-size: 32px;
}}

.header p {{
    color: #94a3b8;
}}

.summary {{
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 15px;
    margin-top: 25px;
}}

.card {{
    background: #1f2937;
    padding: 20px;
    border-radius: 10px;
    text-align: center;
}}

.card h3 {{
    margin: 0;
    color: #94a3b8;
    font-size: 14px;
}}

.card p {{
    font-size: 28px;
    font-weight: bold;
    margin: 10px 0 0;
}}

.section {{
    background: #111827;
    padding: 25px;
    margin-top: 25px;
    border-radius: 12px;
}}

.section h2 {{
    color: #60a5fa;
}}

.critical {{
    color: #ef4444;
}}

.high {{
    color: #f97316;
}}

.medium {{
    color: #facc15;
}}

.low {{
    color: #22c55e;
}}

.recommendation {{
    background: #172033;
    padding: 20px;
    border-left: 5px solid #3b82f6;
    border-radius: 6px;
}}

table {{
    width: 100%;
    border-collapse: collapse;
    margin-top: 15px;
}}

th {{
    background: #1f2937;
    padding: 12px;
    text-align: left;
}}

td {{
    padding: 12px;
    border-bottom: 1px solid #263244;
}}

.footer {{
    margin-top: 30px;
    color: #64748b;
    text-align: center;
}}

</style>

</head>


<body>

<div class="container">

<div class="header">

<h1>🛡️ DarkTrace X</h1>

<h2>Security Threat Intelligence Report</h2>

<p>
Generated on: {report_data["generated_at"]}
</p>

</div>


<div class="summary">

<div class="card">

<h3>TOTAL THREATS</h3>

<p>{total_threats}</p>

</div>


<div class="card">

<h3>PROTECTED DEVICES</h3>

<p>{total_devices}</p>

</div>


<div class="card">

<h3>RISK SCORE</h3>

<p>{risk_score}</p>

</div>


<div class="card">

<h3>RISK LEVEL</h3>

<p class="{risk_level.lower()}">
{risk_level}
</p>

</div>

</div>


<div class="section">

<h2>Threat Severity Analysis</h2>

<table>

<tr>

<th>Severity</th>

<th>Count</th>

</tr>


<tr>

<td class="critical">CRITICAL</td>

<td>{severity_counts["CRITICAL"]}</td>

</tr>


<tr>

<td class="high">HIGH</td>

<td>{severity_counts["HIGH"]}</td>

</tr>


<tr>

<td class="medium">MEDIUM</td>

<td>{severity_counts["MEDIUM"]}</td>

</tr>


<tr>

<td class="low">LOW</td>

<td>{severity_counts["LOW"]}</td>

</tr>

</table>

</div>


<div class="section">

<h2>Recommended Security Action</h2>

<div class="recommendation">

{recommendation}

</div>

</div>


<div class="section">

<h2>Threat Logs</h2>

<table>

<tr>

<th>Threat Type</th>

<th>Source IP</th>

<th>Severity</th>

<th>Message</th>

</tr>
"""


    for threat in threats:

        threat_type = get_value(
            threat,
            "threat_type"
        )

        source_ip = get_value(
            threat,
            "source_ip"
        )

        severity = get_value(
            threat,
            "severity"
        )

        message = get_value(
            threat,
            "message"
        )


        html += f"""

<tr>

<td>{threat_type}</td>

<td>{source_ip}</td>

<td>{severity}</td>

<td>{message}</td>

</tr>

"""


    html += """

</table>

</div>


<div class="section">

<h2>Mitigation History</h2>

<p>
Total mitigation actions:
<strong>
""" + str(total_mitigations) + """
</strong>
</p>

</div>


<div class="footer">

DarkTrace X — Intelligent Cyber Threat Monitoring Dashboard

</div>


</div>

</body>

</html>
"""


    with open(
        html_path,
        "w",
        encoding="utf-8"
    ) as html_file:

        html_file.write(html)


    # --------------------------------------------------------
    # FINISHED
    # --------------------------------------------------------

    print("[6/6] Report generation completed.")

    print()
    print("==============================================")
    print("          DARKTRACE X REPORT")
    print("==============================================")
    print()

    print("Report generated successfully!")
    print()

    print("HTML REPORT:")
    print(html_path)

    print()

    print("JSON REPORT:")
    print(json_path)

    print()

    print("==============================================")
    print()

    return html_path


# ============================================================
# PROGRAM START
# ============================================================

if __name__ == "__main__":

    generate_security_report()