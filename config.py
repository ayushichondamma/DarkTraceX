import os
import secrets
from pathlib import Path

import sys

if getattr(sys, "frozen", False):
    BASE_DIR = Path(sys.executable).resolve().parent
else:
    BASE_DIR = Path(__file__).resolve().parent

ENV_FILE = BASE_DIR / ".env"
ENV_FILE = BASE_DIR / ".env"


# Load environment variables from .env
if ENV_FILE.exists():
    with open(ENV_FILE, "r", encoding="utf-8") as file:
        for line in file:
            line = line.strip()

            if not line or line.startswith("#") or "=" not in line:
                continue

            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip().strip('"').strip("'")

            if key and value and not os.environ.get(key):
                os.environ[key] = value


class Config:

    # Flask security
    SECRET_KEY = os.getenv("SECRET_KEY")

    if not SECRET_KEY:
        raise RuntimeError(
            "SECRET_KEY is missing. Add it to your .env file."
        )

    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.getenv(
        "COOKIE_SECURE", "false"
    ).lower() == "true"

    # MySQL configuration
    MYSQL_HOST = os.getenv("DB_HOST", "localhost")
    MYSQL_USER = os.getenv("DB_USER", "root")
    MYSQL_PASSWORD = os.getenv("DB_PASSWORD")
    MYSQL_DATABASE = os.getenv("DB_NAME", "darktracex")
    MYSQL_PORT = int(os.getenv("DB_PORT", "3306"))

    if not MYSQL_PASSWORD:
        raise RuntimeError(
            "DB_PASSWORD is missing. Add it to your .env file."
        )