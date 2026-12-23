"""Read an Android Bluetooth HCI log (btsnoop) and extract the GATT traffic."""
import struct
import zipfile
from dataclasses import dataclass

CMD, ACL, EVENT = 1, 2, 4
WRITES = {0x12: "write", 0x52: "write-no-response"}
NOTIFICATIONS = {0x1B: "notify", 0x1D: "indicate"}


class CaptureError(Exception):
    pass


@dataclass
class Op:
    time: float  # seconds since the start of the capture
    device: str
    handle: int
    kind: str
    value: bytes
    uuid: str | None = None


def read_file(path):
    """Return raw btsnoop bytes from a log, or from the zip made by `adb bugreport`."""
    if not zipfile.is_zipfile(path):
        with open(path, "rb") as f:
            return f.read()
    with zipfile.ZipFile(path) as z:
        for name in z.namelist():
            if name.endswith("btsnoop_hci.log"):
                return z.read(name)
    raise CaptureError("no btsnoop_hci.log in this zip: enable the Bluetooth HCI snoop log first")


def records(data):
    """Yield (time, received, packet type, payload or None if the log truncated it)."""
    if data[:8] != b"btsnoop\0" or len(data) < 16:
        raise CaptureError("not a btsnoop file")
    datalink = struct.unpack_from(">I", data, 12)[0]
    if datalink not in (1001, 1002):
        raise CaptureError(f"unsupported btsnoop datalink {datalink}")
    pos, start = 16, None
    while pos + 24 <= len(data):
        original, size, flags, _, stamp = struct.unpack_from(">IIIIq", data, pos)
        packet = data[pos + 24:pos + 24 + size]
        pos += 24 + size
        start = stamp if start is None else start
        received = bool(flags & 1)
        if datalink == 1002:
            if not packet:
                continue
            kind, packet = packet[0], packet[1:]
        elif flags & 2:
            kind = EVENT if received else CMD
        else:
            kind = ACL
        complete = size == original and pos <= len(data)
        yield (stamp - start) / 1e6, received, kind, packet if complete else None


def full_uuid(raw):
    if len(raw) == 2:
        return f"0000{raw[1]:02x}{raw[0]:02x}-0000-1000-8000-00805f9b34fb"
    h = raw[::-1].hex()
    return "-".join((h[:8], h[8:12], h[12:16], h[16:20], h[20:]))


def parse(data):
    """Return (operations, number of truncated packets)."""
    devices, uuids, pending, partial = {}, {}, {}, {}
    ops, truncated = [], 0
    for time, received, kind, packet in records(data):
        if packet is None:
            truncated += 1
            partial.clear()
            continue
        if kind == EVENT:
            # LE Connection Complete (plain, enhanced v1, enhanced v2) share this prefix.
            if len(packet) >= 13 and packet[0] == 0x3E and packet[2] in (0x01, 0x0A, 0x29) and packet[3] == 0:
                conn = struct.unpack_from("<H", packet, 4)[0] & 0xFFF
                devices[conn] = ":".join(f"{b:02X}" for b in packet[8:14][::-1])
                for key in [k for k in partial if k[0] == conn]:
                    del partial[key]
            continue
        if kind != ACL or len(packet) < 4:
            continue
        header = struct.unpack_from("<H", packet)[0]
        conn, key = header & 0xFFF, (header & 0xFFF, received)
        if (header >> 12) & 3 == 1:
            if key not in partial:
                continue
            frame = partial.pop(key) + packet[4:]
        else:
            frame = packet[4:]
        if len(frame) < 4 or len(frame) < 4 + struct.unpack_from("<H", frame)[0]:
            partial[key] = frame
            continue
        size, channel = struct.unpack_from("<HH", frame)
        if channel != 4 or size == 0:
            continue
        att = frame[4:4 + size]
        op, device = att[0], devices.get(conn, f"unknown-{conn}")
        if op == 0x08:
            pending[conn] = att[5:]
        elif op == 0x09 and pending.pop(conn, None) == b"\x03\x28" and len(att) > 1 and att[1] in (7, 21):
            for i in range(2, len(att) - att[1] + 1, att[1]):
                handle = struct.unpack_from("<H", att, i + 3)[0]
                uuids[device, handle] = full_uuid(att[i + 5:i + att[1]])
        elif (op in WRITES or op in NOTIFICATIONS) and len(att) >= 3:
            # shortcut: long writes (Prepare/Execute Write) are ignored, add them when a device needs >MTU commands
            name = WRITES.get(op) or NOTIFICATIONS[op]
            ops.append(Op(time, device, struct.unpack_from("<H", att, 1)[0], name, att[3:]))
    for o in ops:
        o.uuid = uuids.get((o.device, o.handle))
    return ops, truncated
