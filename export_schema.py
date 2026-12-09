from db import get_connection
from pathlib import Path

connection = get_connection()
cursor = connection.cursor()

tables = [
    "users",
    "threat_logs",
    "devices",
    "mitigation_logs",
    "incident_investigations",
    "audit_logs"
]

output = [
    "CREATE DATABASE IF NOT EXISTS darktracex;",
    "USE darktracex;",
    ""
]

for table in tables:
    cursor.execute("SHOW CREATE TABLE " + table)
    result = cursor.fetchone()
    output.append(result[1] + ";")
    output.append("")

Path("database/installer_schema.sql").write_text(
    "\n".join(output),
    encoding="utf-8"
)

cursor.close()
connection.close()

print("SUCCESS: Installer database schema exported.")
