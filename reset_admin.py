from getpass import getpass
from werkzeug.security import generate_password_hash
from db import get_connection, authenticate_user

username = "rayteam"

password = getpass("Enter a NEW Admin password: ")
confirm = getpass("Confirm new password: ")

if len(password) < 8:
    print("Password must be at least 8 characters.")
elif password != confirm:
    print("Passwords do not match.")
else:
    conn = get_connection()
    cur = conn.cursor()

    try:
        cur.execute(
            "UPDATE users SET password_hash=%s WHERE username=%s AND role='Admin'",
            (generate_password_hash(password), username)
        )
        conn.commit()

        if cur.rowcount == 1:
            print("PASSWORD UPDATED SUCCESSFULLY")

        else:
            print("ADMIN ACCOUNT NOT FOUND")

    finally:
        cur.close()
        conn.close()

    user = authenticate_user(username, password)

    if user:
        print("LOGIN AUTHENTICATION VERIFIED")
        print("Username:", user["username"])
        print("Role:", user["role"])
    else:
        print("AUTHENTICATION STILL FAILING")
