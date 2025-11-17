import random
import math

class RSA:
    def __init__(self, key_size=1024):
        self.key_size = key_size
        self.public_key = None
        self.private_key = None

    def is_prime(self, n, k=5):
        if n < 2:
            return False
        if n == 2 or n == 3:
            return True
        if n % 2 == 0:
            return False

        r, d = 0, n - 1
        while d % 2 == 0:
            r += 1
            d //= 2
        
        for _ in range(k):
            a = random.randrange(2, n - 1)
            x = pow(a, d, n)

            if x == 1 or x == n - 1:
                continue

            for _ in range(r - 1):
                x = pow(x, 2, n)
                if x == n - 1:
                    break
            else:
                return False
        
        return True
    
    def generate_prime(self, bits):
        while True:
            num = random.getrandbits(bits)
            num |= (1 << bits - 1) | 1
            
            if self.is_prime(num):
                return num
            
    def extended_gcd(self, a, b):
        if a == 0:
            return b, 0, 1

        gcd, x1, y1 = self.extended_gcd(b % a, a)
        x = y1 - (b // a) * x1
        y = x1

        return gcd, x, y

    def mod_inverse(self, e, phi):
        gcd, x, _ = self.extended_gcd(e, phi)
        if gcd != 1:
            raise Exception("Modular inverse does not exist")
        return x % phi
    
    def generate_keypair(self):
        print(f"[*] Generating {self.key_size}-bit RSA key pair...")
        
        bits = self.key_size // 2
        p = self.generate_prime(bits)
        q = self.generate_prime(bits)

        while p == q:
            q = self.generate_prime(bits)
        
        n = p * q
        phi = (p - 1) * (q - 1)
        e = 65537

        while math.gcd(e, phi) != 1:
            e = random.randrange(2, phi)
        
        d = self.mod_inverse(e, phi)

        self.public_key = (e, n)
        self.private_key = (d, n)

        print(f"[+] RSA key pair generated successfully")
        print(f"    Public key (e, n): ({e}, {n})")
        print(f"    Private key (d, n): (HIDDEN, {n})")

        return self.public_key, self.private_key
    
    def encrypt(self, plaintext, public_key):
        e, n = public_key

        plaintext_int = int.from_bytes(plaintext, byteorder='big')

        if plaintext_int >= n:
            raise ValueError("Plaintext too large for key size")
        
        ciphertext_int = pow(plaintext_int, e, n)

        ciphertext_bytes = ciphertext_int.to_bytes((ciphertext_int.bit_length() + 7) // 8, byteorder='big')
        
        return ciphertext_bytes

    def decrypt(self, ciphertext, private_key):
        d, n = private_key

        ciphertext_int = int.from_bytes(ciphertext, byteorder='big')

        plaintext_int = pow(ciphertext_int, d, n)

        plaintext_bytes = plaintext_int.to_bytes((plaintext_int.bit_length() + 7) // 8, byteorder='big')

        return plaintext_bytes
    
    @staticmethod
    def public_key_to_dict(public_key):
        e, n = public_key
        return {
            'e': str(e),
            'n': str(n)
        }
    
    @staticmethod
    def dict_to_public_key(key_dict):
        e = int(key_dict['e'])
        n = int(key_dict['n'])
        return (e, n)
    

def main():
    print("=" * 50)
    print("           RSA ENCRYPTION TEST")
    print("=" * 50)

    rsa = RSA(key_size=512)

    public_key, private_key = rsa.generate_keypair()

    print("\n" + "=" * 50)
    print("Testing RSA Encryption/Decryption")
    print("=" * 50)

    message = b"password"  # 8-byte DES key
    print(f"\nOriginal message: {message}")

    encrypted = rsa.encrypt(message, public_key)
    print(f"Encrypted (hex): {encrypted.hex()}")
    print(f"Encrypted length: {len(encrypted)} bytes")

    decrypted = rsa.decrypt(encrypted, private_key)
    print(f"Decrypted message: {decrypted}")

if __name__ == "__main__":
    main()