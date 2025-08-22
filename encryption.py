from cryptography.fernet import Fernet

# Generate a key (pehli dafa run karke key save kar lo)
def generate_key():
    return Fernet.generate_key()

# Encrypt text
def encrypt_text(key, message: str) -> str:
    f = Fernet(key)
    return f.encrypt(message.encode()).decode()

# Decrypt text
def decrypt_text(key, encrypted_message: str) -> str:
    f = Fernet(key)
    return f.decrypt(encrypted_message.encode()).decode()


# --- Test Run ---
if __name__ == "__main__":
    key = generate_key()
    print("Generated Key:", key)

    text = "CyberShieldTest123"
    encrypted = encrypt_text(key, text)
    decrypted = decrypt_text(key, encrypted)

    print("Original:", text)
    print("Encrypted:", encrypted)
    print("Decrypted:", decrypted)
