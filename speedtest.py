import math
import time

# 96 bit modulus
n = 12345678901234567890123456789012

candidate = math.isqrt(n)
if candidate % 2 == 0:
    candidate -= 1

start = time.perf_counter()
iterations = 0

while time.perf_counter() - start < 10:
    n % candidate
    candidate -= 2
    iterations += 1

rate = iterations / 10

print(f"Candidates per second: {rate:,.0f}")
print(f"Remaining candidates: {iterations:,} per 10 seconds")