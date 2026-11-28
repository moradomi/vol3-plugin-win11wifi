import hashlib
import hmac

ITERATIONS = 4096
SIZE = 32


def derive(passphrase: str, ssid: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha1", passphrase.encode(), ssid, ITERATIONS, SIZE)


def verify(passphrase: str, ssid: bytes, pmk: bytes) -> bool:
    return hmac.compare_digest(derive(passphrase, ssid), pmk)
