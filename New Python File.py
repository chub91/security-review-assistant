import bcrypt

password = input("Enter the password you want to hash: ").strip()

if not password:
    print("No password entered.")
else:
    hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())
    print("\nUse this in creds.env:\n")
    print(f"APP_PASSWORD_HASH={hashed.decode()}")