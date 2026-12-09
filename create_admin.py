from getpass import getpass
from db import create_user

print("\n================================")
print("   DARKTRACE X - ADMIN SETUP")
print("================================\n")

username = input("Create Admin username: ").strip()
password = getpass("Create Admin password: ")
confirm_password = getpass("Confirm Admin password: ")

if not username:
    print("[ERROR] Username cannot be empty.")

elif len(password) < 8:
    print("[ERROR] Password must contain at least 8 characters.")

elif password != confirm_password:
    print("[ERROR] Passwords do not match.")

else:
    result = create_user(username, password, "Admin")

    if result:
        print("\n[SUCCESS] Admin account created.")
    else:
        print("\n[ERROR] Admin account creation failed.")
