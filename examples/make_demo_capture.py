"""Build a synthetic capture of an imaginary LED lamp, to try unapp without hardware."""
import struct
import sys

LAMP = "C0:FF:EE:12:34:56"
UUID = "0000fff3-0000-1000-8000-00805f9b34fb"


def seal(*body):
    return bytes(body) + bytes([sum(body) & 0xFF])


POWER = [seal(0x7E, 0x04, 0x01, s, 0, 0) for s in (1, 0, 1)]
COLOR = [seal(0x7E, 0x05, 0x03, *rgb) for rgb in
         ((255, 0, 0), (0, 255, 0), (0, 0, 255), (255, 120, 10), (80, 0, 200), (12, 200, 90))]
LEVEL = [seal(0x7E, 0x01, 0x02, v, 0, 0) for v in (10, 35, 60, 80, 100)]


class Log:
    def __init__(self):
        self.data = b"btsnoop\0" + struct.pack(">II", 1, 1002)
        self.time = 0

    def packet(self, received, payload):
        self.data += struct.pack(">IIIIq", len(payload), len(payload), int(received), 0, self.time) + payload
        self.time += 1000

    def connect(self, conn=0x40, address=LAMP):
        peer = bytes.fromhex(address.replace(":", ""))[::-1]
        body = struct.pack("<BBHBB", 1, 0, conn, 0, 0) + peer + bytes(7)
        self.packet(True, bytes([4, 0x3E, len(body)]) + body)

    def att(self, received, pdu, conn=0x40, mtu=27):
        frame = struct.pack("<HH", len(pdu), 4) + pdu
        for i in range(0, len(frame), mtu):
            part, flag = frame[i:i + mtu], 1 if i else (2 if received else 0)
            self.packet(received, struct.pack("<BHH", 2, conn | flag << 12, len(part)) + part)

    def discover(self, handle=0x0E, short_uuid=0xFFF3, conn=0x40):
        self.att(False, struct.pack("<BHHH", 0x08, 1, 0xFFFF, 0x2803), conn)
        self.att(True, struct.pack("<BBHBHH", 0x09, 7, handle - 1, 0x04, handle, short_uuid), conn)

    def write(self, value, handle=0x0E, conn=0x40, after=1.5):
        self.time += int(after * 1e6)
        self.att(False, struct.pack("<BH", 0x52, handle) + value, conn)


def demo():
    log = Log()
    log.connect()
    log.discover()
    log.att(False, struct.pack("<BH", 0x12, 0x11) + b"\1\0")  # turn notifications on
    for value in POWER + COLOR + LEVEL:
        log.write(value)
    log.att(True, struct.pack("<BH", 0x1B, 0x10) + b"\x7e\x00\x01")
    return log.data


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "demo.log"
    with open(path, "wb") as f:
        f.write(demo())
    print("wrote", path)
