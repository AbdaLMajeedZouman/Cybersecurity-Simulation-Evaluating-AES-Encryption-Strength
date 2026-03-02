from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.backends import default_backend
import os
import time

# Generate a random 128-bit key (16 bytes)
key = os.urandom(16) 

# Convert the random key to binary and hex for display
binary_key = ''.join(format(b, '08b') for b in key)
decimal_key = int(binary_key, 2)
key_hex = key.hex()

print("Key length (bytes):", len(key))
print(f"Random Key (binary): {binary_key} ({decimal_key})")
print(f"Random Key (hex): {key_hex}")
print("------------------------------------------------------------------------------")

# The paragraph to be encrypted
plaintext = b"Someone is trying to listen to our conversation!!"

# Padding (AES requires 16-byte blocks)
padder = padding.PKCS7(128).padder()
padded_data = padder.update(plaintext) + padder.finalize()

cipher = Cipher(algorithms.AES(key), modes.ECB(), backend=default_backend())
encryptor = cipher.encryptor()
ciphertext = encryptor.update(padded_data) + encryptor.finalize()
ciphertext_hex = ciphertext.hex()

print("Plaintext :", plaintext.decode())
print("Ciphertext (hex):", ciphertext_hex)
print("------------------------------------------------------------------------------")

print("Choose the brute force scenario:")
print("1. Missing last 1 byte (8 bits)")
print("2. Missing last 4 bytes (32 bits)")
print("3. Missing last 8 bytes (64 bits)")
choice = input("Enter choice (1, 2, or 3): ")

if choice == "1":
    missing_bytes = 1
elif choice == "2":
    missing_bytes = 4
elif choice == "3":
    missing_bytes = 8
else:
    print("Invalid choice, defaulting to 1 byte.")
    missing_bytes = 1

missing_bits = missing_bytes * 8

# Split the original key to simulate the attacker knowing only part of it
known_part_string = binary_key[:-missing_bits]
unknown_part_string = binary_key[-missing_bits:]

known_part_int = int(known_part_string, 2)
known_bytes_len = 16 - missing_bytes
known_part = known_part_int.to_bytes(known_bytes_len, byteorder='big')

print(f"Attacker knows {known_bytes_len} bytes. Cracking last {missing_bytes} byte(s)...")

unknown_part_int = int(unknown_part_string, 2)
attempts = 0
found = False
timeout_seconds = 1800  # 30 minutes limit

start_time = time.time() 

for guess in range(2**missing_bits):
    attempts += 1
    
    # Optional: Periodically check time to satisfy the timeout requirement
    if attempts % 500000 == 0:
        elapsed = time.time() - start_time
        if elapsed > timeout_seconds:
            print(f"\n[!] STOPPED: Attack exceeded {timeout_seconds/60} minutes.")
            break
        print(f"Still searching... reached {attempts} attempts", end='\r')

    if guess == unknown_part_int:
        end_time = time.time()
        elapsed_time = round(end_time - start_time, 4)
        
        missing_bin = format(guess, f'0{missing_bits}b')
        print(f"\nFound missing part: {guess} (binary: {missing_bin})")
        
        found = True
        Attacked_Key = known_part + guess.to_bytes(missing_bytes, byteorder='big')
        break

print("---------------------------------------------------------------------------")

if found:
    # Decrypt using the found key
    cipher = Cipher(algorithms.AES(Attacked_Key), modes.ECB(), backend=default_backend())
    decryptor = cipher.decryptor()
    padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()

    unpadder = padding.PKCS7(128).unpadder()
    plaintext_decrypted = unpadder.update(padded_plaintext) + unpadder.finalize()
    final_message = plaintext_decrypted.decode()

    print(f"After this {attempts} attempts, the attacker successfully cracked the key and found the missing part in time ({elapsed_time} seconds) and successfully decrypted the message: {final_message}")
else:
    total_elapsed = round(time.time() - start_time, 2)
    print(f"Attack failed or timed out after {attempts} attempts and {total_elapsed} seconds.")