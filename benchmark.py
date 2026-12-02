
import math
import time

from Encryption import (
    generate_prime,
    rsa_generate_key,
    rsa_encrypt_text,
    rsa_decrypt_text,
)

# Benchmark configuration
KEY_SIZES = [88]
TRIALS = 3
PLAINTEXT = "RSA performance benchmark"


def generate_key_pair(key_size):
    prime_bits = key_size // 2

    while True:
        p = generate_prime(prime_bits)
        q = generate_prime(key_size - prime_bits)

        if p != q:
            return rsa_generate_key(p, q)


def brute_force_rsa(ciphertext, n, e):
    """Sequential trial division to factor n and recover the plaintext."""
    start = time.perf_counter()

    # Start at the square root of n and check odd factors downward
    candidate = math.isqrt(n)

    if candidate % 2 == 0:
        candidate -= 1

    while candidate > 1:
        if n % candidate == 0:
            p = candidate
            q = n // p

            # Calculate private exponent
            phi = (p - 1) * (q - 1)
            d = pow(e, -1, phi)

            # Decrypt ciphertext
            blocks = [pow(c, d, n) for c in ciphertext]
            recovered = "".join(chr(value) for value in blocks)

            elapsed = time.perf_counter() - start
            return recovered, elapsed, True

        candidate -= 2

    elapsed = time.perf_counter() - start
    return None, elapsed, False


def benchmark_key_size(key_size):
    results = []

    for trial in range(1, TRIALS + 1):

        # Key generation
        start = time.perf_counter()
        private_key, public_key = generate_key_pair(key_size)
        key_time = time.perf_counter() - start

        # Encryption
        start = time.perf_counter()
        ciphertext = rsa_encrypt_text(public_key, PLAINTEXT)
        encryption_time = time.perf_counter() - start

        # Decryption
        start = time.perf_counter()
        decrypted = rsa_decrypt_text(private_key, ciphertext)
        decryption_time = time.perf_counter() - start

        if decrypted != PLAINTEXT:
            raise RuntimeError("RSA decryption verification failed.")

        # Brute-force attack
        n, e = public_key
        recovered, brute_time, brute_success = brute_force_rsa(
            ciphertext, n, e
        )

        if brute_success and recovered != PLAINTEXT:
            raise RuntimeError("Brute-force decryption verification failed.")

        total_time = key_time + encryption_time + decryption_time + brute_time

        results.append({
            "key": key_time,
            "encryption": encryption_time,
            "decryption": decryption_time,
            "brute_force": brute_time,
            "total": total_time,
        })

        print(f"\nTrial {trial}/{TRIALS}")
        print(f"Key Generation: {key_time:.6f} seconds")
        print(f"Encryption:     {encryption_time:.6f} seconds")
        print(f"Decryption:     {decryption_time:.6f} seconds")
        print(f"Brute Force:    {brute_time:.6f} seconds")
        print(f"Attack Success: {brute_success}")

    # Calculate averages
    print("\nAVERAGES:")

    for operation in ("key", "encryption", "decryption",
                      "brute_force", "total"):
        average = sum(r[operation] for r in results) / len(results)
        print(f"{operation.replace('_', ' ').title():16} {average:.6f} seconds")


def main():
    print("RSA PERFORMANCE BENCHMARK")
    print(f"Plaintext: {PLAINTEXT}")
    print(f"Trials per key size: {TRIALS}")

    for key_size in KEY_SIZES:
        print(f"\n{'=' * 50}")
        print(f"RSA KEY SIZE: {key_size} BITS")
        print("=" * 50)

        benchmark_key_size(key_size)

    print("\nBenchmark complete.")


if __name__ == "__main__":
    main()