import hashlib
import base64
import os

def derive_key(password: str):
    # Derivam o cheie din parola cu SHA-256
    return hashlib.sha256(password.encode()).digest()

def xor_crypt(data: bytes, key: bytes):
    # Criptare simpla XOR - usor de inteles, perfect pentru invatat
    return bytes([b ^ key[i % len(key)] for i, b in enumerate(data)])

def main():
    print("🔒 ENCRYPTION TOOL - Encryption Enchanter")
    print("=" * 45)
    print("1. Cripteaza mesaj")
    print("2. Decripteaza mesaj")
    choice = input("\nAlege (1/2): ")

    password = input("Introdu parola secreta: ")
    key = derive_key(password)

    if choice == "1":
        msg = input("Introdu mesajul de criptat: ")
        encrypted = xor_crypt(msg.encode(), key)
        encoded = base64.b64encode(encrypted).decode()
        print(f"\n✅ Mesaj criptat:")
        print(encoded)
        print("\nTrimite codul asta cuiva, fara parola!")
    elif choice == "2":
        encoded = input("Introdu mesajul criptat: ")
        try:
            encrypted = base64.b64decode(encoded)
            decrypted = xor_crypt(encrypted, key).decode()
            print(f"\n✅ Mesaj decriptat:")
            print(decrypted)
        except:
            print("❌ Parola gresita sau mesaj invalid!")
    else:
        print("❌ Alegere invalida!")

if __name__ == "__main__":
    main()
