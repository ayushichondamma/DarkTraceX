import mysql.connector
import sys
from pathlib import Path
from config import Config


def initialize_database():

    connection = None
    cursor = None

    try:
        # Connect to MySQL server
        connection = mysql.connector.connect(
            host=Config.MYSQL_HOST,
            user=Config.MYSQL_USER,
            password=Config.MYSQL_PASSWORD,
            port=Config.MYSQL_PORT
        )

        cursor = connection.cursor()

        # Create project database
        database = Config.MYSQL_DATABASE

        cursor.execute(
            f"CREATE DATABASE IF NOT EXISTS `{database}` "
            "CHARACTER SET utf8mb4 "
            "COLLATE utf8mb4_0900_ai_ci"
        )

        cursor.close()
        connection.close()

        # Connect to project database
        connection = mysql.connector.connect(
            host=Config.MYSQL_HOST,
            user=Config.MYSQL_USER,
            password=Config.MYSQL_PASSWORD,
            database=database,
            port=Config.MYSQL_PORT
        )

        cursor = connection.cursor()

        # Locate installer schema
        if getattr(sys, "frozen", False):
            schema_path = (
                Path(sys._MEIPASS)
                / "database"
                / "installer_schema.sql"
            )
        else:
            schema_path = (
                Path(__file__).resolve().parent
                / "database"
                / "installer_schema.sql"
            )

        schema = schema_path.read_text(encoding="utf-8")

        # Create all database tables
        for statement in schema.split(";"):

            statement = statement.strip()

            if not statement:
                continue

            if statement.upper().startswith("CREATE DATABASE"):
                continue

            if statement.upper().startswith("USE "):
                continue

            statement = statement.replace(
                "CREATE TABLE ",
                "CREATE TABLE IF NOT EXISTS ",
                1
            )

            cursor.execute(statement)

        connection.commit()

        print("[SUCCESS] DarkTrace X database initialized.")
        print("[SUCCESS] All six database tables are ready.")

        return True

    except Exception as error:
        print("[ERROR] Database initialization failed:", error)
        return False

    finally:
        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()


if __name__ == "__main__":
    initialize_database()