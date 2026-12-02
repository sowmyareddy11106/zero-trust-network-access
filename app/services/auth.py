import os
from dotenv import load_dotenv

load_dotenv()

def authenticate_user(username, password):
    correct_username = os.getenv("ADMIN_USERNAME")
    correct_password = os.getenv("ADMIN_PASSWORD")

    if username == correct_username and password == correct_password:
        return True

    return False