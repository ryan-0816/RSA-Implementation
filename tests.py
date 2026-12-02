# Test RSA implementation using known-answer test vectors
# https://legacy.cryptool.org/en/cto/rsa-step-by-step.html
# https://www.cs.utexas.edu/~mitra/honors/soln.html
# https://florias-papadopoulos.github.io/toolbox/rsa/#p=61&q=53&e=17&fmt=num&m=65&do=enc

import unittest

from Encryption import rsa_encrypt, rsa_decrypt, modular_inverse


class RSATests(unittest.TestCase):

    # Test 1: CrypTool example
    def test_cryptool_example(self):
        p = 11
        q = 13
        e = 23
        d = 47
        n = p * q

        plaintext = 7
        expected_ciphertext = 2

        self.assertEqual(rsa_encrypt((n, e), plaintext), expected_ciphertext)
        self.assertEqual(rsa_decrypt((p, q, d), expected_ciphertext), plaintext)

    # Test 2: University of Texas at Austin example
    def test_austin_example(self):
        p = 3
        q = 11
        e = 7
        d = 3
        n = p * q

        plaintext = 2
        expected_ciphertext = 29

        self.assertEqual(rsa_encrypt((n, e), plaintext), expected_ciphertext)
        self.assertEqual(rsa_decrypt((p, q, d), expected_ciphertext), plaintext)

    # Test 3: RSA encryption and decryption website
    def test_website_example(self):
        p = 61
        q = 53
        e = 17
        d = 2753
        n = p * q

        plaintext = 65
        expected_ciphertext = 2790

        self.assertEqual(rsa_encrypt((n, e), plaintext), expected_ciphertext)
        self.assertEqual(rsa_decrypt((p, q, d), expected_ciphertext), plaintext)

    # Test 4: Modular inverse
    def test_modular_inverse(self):
        self.assertEqual(modular_inverse(17, 3120), 2753)
        self.assertEqual(modular_inverse(7, 120), 103)

    # Test 5: Invalid plaintext input
    def test_invalid_plaintext(self):
        n = 3233
        e = 17

        with self.assertRaises(ValueError):
            rsa_encrypt((n, e), -1)

        with self.assertRaises(ValueError):
            rsa_encrypt((n, e), n)


if __name__ == "__main__":
    unittest.main()