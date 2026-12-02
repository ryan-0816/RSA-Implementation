
import math
import time
import secrets

bit_size = 96

# generate a random modulus-sized integer
n = secrets.randbits(bit_size) | (1 << (bit_size - 1)) | 1

candidate = math.isqrt(n)

if candidate % 2 == 0:
    candidate -= 1

start = time.perf_counter()
iterations = 0
duration = 10

while time.perf_counter() - start < duration:
    n % candidate
    candidate -= 2
    iterations += 1

elapsed = time.perf_counter() - start
rate = iterations / elapsed

print(f"Modulus size: {n.bit_length()} bits")
print(f"Candidates tested: {iterations:,}")
print(f"Time elapsed: {elapsed:.2f} seconds")
print(f"Candidates per second: {rate:,.0f}")