# Brute force an RSA key

import math

def brute_force_rsa(ciphertext, n, e):

    # factor n into p and q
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

    # calculate Euler's totient
    phi = (p - 1) * (q - 1)

    # calculate private exponent
    d = pow(e, -1, phi)

    print(f"d = {d}")

    # decrypt each ciphertext block
    plaintext_blocks = []

    for c in ciphertext:
        m = pow(c, d, n)
        plaintext_blocks.append(m)

    return plaintext_blocks


# encrypted message
ciphertext = [14338624208814468782, 5189816748597631871, 7707480135535117631, 14338624208814468782]

# public key
n = 14913517716306795791

e = 10353079250592114211

# execute brute force
plaintext = brute_force_rsa(ciphertext, n, e)

print("\nDecrypted message:")

string = ""
for letter in plaintext:
    string = string + chr(letter)

print(string)