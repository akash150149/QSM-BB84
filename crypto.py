"""UTF-8 bit encoding and One-Time Pad (XOR) encryption helpers."""

from __future__ import annotations


def text_to_bits(text: str) -> list[int]:
    """Encode a UTF-8 string into a list of bits (0 or 1)."""
    data = text.encode("utf-8")
    bits: list[int] = []
    for byte in data:
        bits.extend(int(b) for b in f"{byte:08b}")
    return bits


def bits_to_text(bits: list[int], errors: str = "strict") -> str:
    """Decode a list of bits (length multiple of 8) back to a UTF-8 string."""
    if len(bits) % 8 != 0:
        raise ValueError("Bit list length must be a multiple of 8.")
    byte_values = bytearray()
    for i in range(0, len(bits), 8):
        chunk = bits[i : i + 8]
        byte_values.append(int("".join(str(b) for b in chunk), 2))
    return byte_values.decode("utf-8", errors=errors)


def xor_encrypt(message_bits: list[int], key_bits: list[int]) -> list[int]:
    """Encrypt message bits with a One-Time Pad key using bitwise XOR."""
    if len(key_bits) < len(message_bits):
        raise ValueError(
            f"Key too short: need {len(message_bits)} bits, got {len(key_bits)}."
        )
    return [m ^ k for m, k in zip(message_bits, key_bits)]


def xor_decrypt(cipher_bits: list[int], key_bits: list[int]) -> list[int]:
    """Decrypt ciphertext bits with the matching One-Time Pad key."""
    return xor_encrypt(cipher_bits, key_bits)


def bits_to_hex(bits: list[int]) -> str:
    """Format a bit list as a compact uppercase hexadecimal string."""
    padded = list(bits)
    while len(padded) % 4 != 0:
        padded.append(0)
    hex_chars = []
    for i in range(0, len(padded), 4):
        nibble = "".join(str(b) for b in padded[i : i + 4])
        hex_chars.append(f"{int(nibble, 2):X}")
    return "".join(hex_chars)


def bits_to_str(bits: list[int], max_len: int = 32) -> str:
    """Format a bit list as a binary preview string."""
    bit_str = "".join(str(b) for b in bits)
    if len(bit_str) > max_len:
        return f"{bit_str[:max_len]}… ({len(bit_str)} bits)"
    return bit_str
