import os
import re
import tkinter as tk
from tkinter import messagebox

import bcrypt
from dotenv import load_dotenv

CREDS_FILE = "creds.env"
MIN_PASSWORD_LENGTH = 9


def load_existing_values():
    values = {}
    if os.path.exists(CREDS_FILE):
        with open(CREDS_FILE, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip()
    return values


def save_values(values):
    with open(CREDS_FILE, "w", encoding="utf-8") as f:
        for key, value in values.items():
            f.write(f"{key}={value}\n")


def validate_password(password):
    if len(password) < MIN_PASSWORD_LENGTH:
        return f"Password must be at least {MIN_PASSWORD_LENGTH} characters long."

    if not re.search(r"[A-Z]", password):
        return "Password must contain at least one uppercase letter."

    if not re.search(r"[a-z]", password):
        return "Password must contain at least one lowercase letter."

    if not re.search(r"[0-9]", password):
        return "Password must contain at least one number."

    if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        return "Password must contain at least one special character."

    return None


def update_password():
    username = username_var.get().strip()
    password = password_var.get().strip()
    confirm_password = confirm_password_var.get().strip()
    admin_username = admin_var.get().strip()

    if not username:
        messagebox.showerror("Error", "Username is required.")
        return

    if not password:
        messagebox.showerror("Error", "Password is required.")
        return

    if password != confirm_password:
        messagebox.showerror("Error", "Passwords do not match.")
        return

    validation_error = validate_password(password)
    if validation_error:
        messagebox.showerror("Weak Password", validation_error)
        return

    hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")

    existing = load_existing_values()

    updated = {
        "OPENAI_API_KEY": existing.get("OPENAI_API_KEY", ""),
        "APP_USERNAME": username,
        "APP_PASSWORD_HASH": hashed,
        "APP_ADMIN_USERNAME": admin_username or username,
    }

    save_values(updated)

    password_var.set("")
    confirm_password_var.set("")
    messagebox.showinfo("Success", "Password updated successfully.")


def toggle_password_visibility():
    if show_password_var.get():
        password_entry.config(show="")
        confirm_password_entry.config(show="")
    else:
        password_entry.config(show="*")
        confirm_password_entry.config(show="*")


load_dotenv(CREDS_FILE)
existing = load_existing_values()

root = tk.Tk()
root.title("Security Review Assistant Password Manager")
root.geometry("460x340")
root.resizable(False, False)

tk.Label(root, text="App Username").pack(pady=(15, 2))
username_var = tk.StringVar(value=existing.get("APP_USERNAME", ""))
tk.Entry(root, textvariable=username_var, width=42).pack()

tk.Label(root, text="New Password").pack(pady=(10, 2))
password_var = tk.StringVar()
password_entry = tk.Entry(root, textvariable=password_var, width=42, show="*")
password_entry.pack()

tk.Label(root, text="Confirm New Password").pack(pady=(10, 2))
confirm_password_var = tk.StringVar()
confirm_password_entry = tk.Entry(root, textvariable=confirm_password_var, width=42, show="*")
confirm_password_entry.pack()

show_password_var = tk.BooleanVar(value=False)
tk.Checkbutton(
    root,
    text="Show Passwords",
    variable=show_password_var,
    command=toggle_password_visibility
).pack(pady=(8, 4))

tk.Label(root, text="Admin Username").pack(pady=(8, 2))
admin_var = tk.StringVar(value=existing.get("APP_ADMIN_USERNAME", existing.get("APP_USERNAME", "")))
tk.Entry(root, textvariable=admin_var, width=42).pack()

tk.Label(
    root,
    text="Password must contain:\n9+ characters, uppercase, lowercase, number, special character",
    fg="gray",
    justify="center"
).pack(pady=12)

tk.Button(root, text="Update Password", command=update_password, width=22).pack(pady=10)

root.mainloop()