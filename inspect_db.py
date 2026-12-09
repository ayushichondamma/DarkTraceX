from db import get_connection

connection = get_connection()
cursor = connection.cursor()

for table in ["devices", "threat_logs"]:
    print("\n---", table, "TABLE ---")
    cursor.execute(f"DESCRIBE {table}")
    for column in cursor.fetchall():
        print(column)

print("\n--- SAMPLE DEVICES ---")
cursor.execute("SELECT * FROM devices LIMIT 5")
for row in cursor.fetchall():
    print(row)

cursor.close()
connection.close()
