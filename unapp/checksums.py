"""Checksums commonly used by Bluetooth gadgets. Each takes the covered bytes and returns the checksum bytes.

The source of the matching function is copied into the generated driver, so each one must stand alone.
"""


def sum8(data):
    return bytes([sum(data) & 0xFF])


def neg_sum8(data):
    return bytes([-sum(data) & 0xFF])


def xor8(data):
    x = 0
    for b in data:
        x ^= b
    return bytes([x])


def crc8(data):
    c = 0
    for b in data:
        c ^= b
        for _ in range(8):
            c = (c << 1 ^ 0x07) & 0xFF if c & 0x80 else c << 1
    return bytes([c])


def crc8_maxim(data):
    c = 0
    for b in data:
        c ^= b
        for _ in range(8):
            c = c >> 1 ^ 0x8C if c & 1 else c >> 1
    return bytes([c])


def crc16_modbus(data):
    c = 0xFFFF
    for b in data:
        c ^= b
        for _ in range(8):
            c = c >> 1 ^ 0xA001 if c & 1 else c >> 1
    return c.to_bytes(2, "little")


ALL = (sum8, xor8, neg_sum8, crc8, crc8_maxim, crc16_modbus)
