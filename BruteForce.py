# Brute force an RSA key

import math

def brute_force_rsa(ciphertext, n, e):

    # Step 1: Factor n into p and q
    start = math.isqrt(n)

    if start % 2 == 0:
        start -= 1

    p = None

    for i in range(start, 1, -2):
        if n % i == 0:
            p = i
            break

    if p is None:
        raise ValueError("Could not factor n")

    q = n // p

    print(f"p = {p}")
    print(f"q = {q}")

    # Step 2: Calculate Euler's totient
    phi = (p - 1) * (q - 1)

    # Step 3: Calculate private exponent
    d = pow(e, -1, phi)

    print(f"d = {d}")

    # Step 4: Decrypt each ciphertext block
    plaintext_blocks = []

    for c in ciphertext:
        m = pow(c, d, n)
        plaintext_blocks.append(m)

    return plaintext_blocks


# Encrypted message
ciphertext = [1687296032922236299, 748593081313987939]

# Public key (n, e)
n = 11334036363430507547

e = 5753216079508576855

# Run attack
plaintext = brute_force_rsa(ciphertext, n, e)

print("\nDecrypted integer blocks:")

string = ""
for letter in plaintext:
    string = string + chr(letter)

print(string)