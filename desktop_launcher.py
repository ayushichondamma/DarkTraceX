import os
import sys
import time
import secrets
import threading
import urllib.request
from pathlib import Path
import tkinter as tk
from tkinter import messagebox, simpledialog
import mysql.connector
import webview


# --------------------------------------------------
# APPLICATION DIRECTORY
# --------------------------------------------------

if getattr(sys, "frozen", False):
    BASE_DIR = Path(sys.executable).resolve().parent
else:
    BASE_DIR = Path(__file__).resolve().parent

ENV_FILE = BASE_DIR / ".env"


# --------------------------------------------------
# FIRST-TIME DATABASE CONFIGURATION
# --------------------------------------------------

def setup_database_settings():

    root = tk.Tk()
    root.title("DarkTrace X - Database Setup")
    root.geometry("430x340")
    root.resizable(False, False)

    tk.Label(
        root,
        text="DARKTRACE X",
        font=("Arial", 18, "bold")
    ).pack(pady=12)

    tk.Label(
        root,
        text="Enter your local MySQL connection details"
    ).pack(pady=5)

    fields = {}

    labels = [
        ("MySQL Host", "localhost"),
        ("MySQL Username", "root"),
        ("MySQL Password", ""),
        ("Database Name", "darktracex"),
        ("MySQL Port", "3306")
    ]

    for label, default in labels:

        frame = tk.Frame(root)
        frame.pack(fill="x", padx=30, pady=5)

        tk.Label(
            frame,
            text=label,
            width=16,
            anchor="w"
        ).pack(side="left")

        entry = tk.Entry(
            frame,
            width=25,
            show="*" if label == "MySQL Password" else ""
        )

        entry.insert(0, default)
        entry.pack(side="right")

        fields[label] = entry

    result = {"success": False}

    def save_settings():

        host = fields["MySQL Host"].get().strip()
        username = fields["MySQL Username"].get().strip()
        password = fields["MySQL Password"].get()
        database = fields["Database Name"].get().strip()
        port = fields["MySQL Port"].get().strip()

        if not host or not username or not password or not database:
            messagebox.showerror(
                "Missing Information",
                "Please fill in all database fields.",
                parent=root
            )
            return

        try:
            port_number = int(port)

            if not 1 <= port_number <= 65535:
                raise ValueError

            # Test MySQL connection
            connection = mysql.connector.connect(
                host=host,
                user=username,
                password=password,
                port=port_number
            )

            connection.close()

            env_content = (
                f"DB_HOST={host}\n"
                f"DB_USER={username}\n"
                f"DB_PASSWORD={password}\n"
                f"DB_NAME={database}\n"
                f"DB_PORT={port_number}\n"
                f"SECRET_KEY={secrets.token_urlsafe(48)}\n"
                "COOKIE_SECURE=false\n"
            )

            ENV_FILE.write_text(
                env_content,
                encoding="utf-8"
            )

            result["success"] = True
            root.destroy()

        except Exception as error:

            messagebox.showerror(
                "Database Connection Failed",
                str(error),
                parent=root
            )

    tk.Button(
        root,
        text="CONNECT AND CONTINUE",
        command=save_settings,
        width=25,
        height=2
    ).pack(pady=18)

    root.mainloop()

    return result["success"]


# --------------------------------------------------
# FIRST ADMIN ACCOUNT
# --------------------------------------------------

def setup_first_admin():

    from db import get_connection, create_user

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("SELECT COUNT(*) FROM users")
    count = cursor.fetchone()[0]

    cursor.close()
    connection.close()

    if count > 0:
        return True

    root = tk.Tk()
    root.withdraw()

    username = simpledialog.askstring(
        "Admin Setup",
        "Create your Admin username:"
    )

    if not username or not username.strip():
        messagebox.showerror(
            "Admin Setup",
            "An Admin username is required."
        )
        root.destroy()
        return False

    password = simpledialog.askstring(
        "Admin Setup",
        "Create your Admin password (minimum 8 characters):",
        show="*"
    )

    if not password or len(password) < 8:
        messagebox.showerror(
            "Admin Setup",
            "Password must contain at least 8 characters."
        )
        root.destroy()
        return False

    confirm = simpledialog.askstring(
        "Admin Setup",
        "Confirm your Admin password:",
        show="*"
    )

    if password != confirm:
        messagebox.showerror(
            "Admin Setup",
            "Passwords do not match."
        )
        root.destroy()
        return False

    success = create_user(
        username.strip(),
        password,
        "Admin"
    )

    root.destroy()

    if success:
        messagebox.showinfo(
            "Setup Complete",
            "Your DarkTrace X Admin account has been created."
        )
        return True

    messagebox.showerror(
        "Admin Setup",
        "Unable to create the Admin account."
    )

    return False


# --------------------------------------------------
# START FLASK SERVER
# --------------------------------------------------

def start_server(app):

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False,
        use_reloader=False,
        threaded=True
    )


# --------------------------------------------------
# APPLICATION STARTUP
# --------------------------------------------------

if __name__ == "__main__":

    root = tk.Tk()
    root.withdraw()

    try:

        # Create configuration on first launch
        if not ENV_FILE.exists():

            root.destroy()

            if not setup_database_settings():
                sys.exit(1)

            root = tk.Tk()
            root.withdraw()

        # Initialize all six database tables
        from initialize_database import initialize_database

        if not initialize_database():

            messagebox.showerror(
                "Database Error",
                "Unable to initialize DarkTrace X database."
            )

            sys.exit(1)

        # Create first Admin if required
        if not setup_first_admin():

            sys.exit(1)

        # Import Flask only after configuration is ready
        from app import app

        server_thread = threading.Thread(
            target=start_server,
            args=(app,),
            daemon=True
        )

        server_thread.start()

        # Wait for application
        for attempt in range(30):

            try:
                urllib.request.urlopen(
                    "http://127.0.0.1:5000",
                    timeout=2
                )
                break

            except Exception:
                time.sleep(1)

        else:

            messagebox.showerror(
                "Startup Error",
                "DarkTrace X server failed to start."
            )

            sys.exit(1)

        root.destroy()

        # Open desktop application
        webview.create_window(
            "DARKTRACE X | Cybersecurity Operations",
            "http://127.0.0.1:5000",
            width=1440,
            height=900,
            min_size=(1100, 700),
            background_color="#080d18"
        )

        webview.start()

    except Exception as error:

        messagebox.showerror(
            "DarkTrace X Startup Error",
            str(error)
        )

        sys.exit(1)