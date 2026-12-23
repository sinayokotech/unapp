import contextlib
import io
import random
import struct
import sys
import tempfile
import types
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "examples")]

from make_demo_capture import COLOR, LAMP, LEVEL, POWER, UUID, Log, demo  # noqa: E402
from unapp import checksums  # noqa: E402
from unapp.analyze import find_checksum, find_commands, looks_encrypted  # noqa: E402
from unapp.capture import CaptureError, parse  # noqa: E402
from unapp.cli import main  # noqa: E402
from unapp.generate import driver  # noqa: E402


def cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main([str(a) for a in args])
    return code, out.getvalue(), err.getvalue()


class Capture(unittest.TestCase):
    def test_address_uuid_and_values(self):
        ops, truncated = parse(demo())
        writes = [o for o in ops if o.uuid]
        self.assertEqual({(o.device, o.uuid) for o in writes}, {(LAMP, UUID)})
        self.assertEqual([o.value for o in writes], POWER + COLOR + LEVEL)
        self.assertEqual(truncated, 0)

    def test_fragmented_write(self):
        log = Log()
        log.connect()
        log.write(bytes(range(100)))
        self.assertEqual(parse(log.data)[0][0].value, bytes(range(100)))

    def test_long_uuid(self):
        log = Log()
        log.connect()
        raw = bytes(range(16))
        log.att(False, struct.pack("<BHHH", 0x08, 1, 0xFFFF, 0x2803))
        log.att(True, struct.pack("<BBHBH", 0x09, 21, 13, 4, 14) + raw)
        log.write(b"abc")
        self.assertEqual(parse(log.data)[0][0].uuid, "0f0e0d0c-0b0a-0908-0706-050403020100")

    def test_damaged_files(self):
        with self.assertRaises(CaptureError):
            parse(b"hello")
        data = demo()
        for cut in range(16, len(data), 7):
            parse(data[:cut])
        rng = random.Random(1)
        for _ in range(300):
            bad = bytearray(data)
            for _ in range(5):
                bad[rng.randrange(16, len(bad))] = rng.randrange(256)
            for o in [parse(bytes(bad))[0]]:
                find_commands(o)


class Analysis(unittest.TestCase):
    def test_known_checksum_values(self):
        # Published check values for the ASCII string "123456789".
        text = b"123456789"
        self.assertEqual(checksums.crc8(text), b"\xf4")
        self.assertEqual(checksums.crc8_maxim(text), b"\xa1")
        self.assertEqual(checksums.crc16_modbus(text), b"\x37\x4b")

    def test_every_checksum_is_found(self):
        rng = random.Random(2)
        for func in checksums.ALL:
            for start in (0, 1, 2, 4):
                for footer in (b"", b"\xef"):
                    bodies = [b"\x7e\x05\x11\x22" + rng.randbytes(5) for _ in range(5)]
                    k = find_checksum([b + func(b[start:]) + footer for b in bodies])
                    self.assertEqual((k.func, k.start), (func, start))

    def test_no_checksum_invented(self):
        rng = random.Random(3)
        for _ in range(300):
            self.assertIsNone(find_checksum([rng.randbytes(8) for _ in range(5)]))

    def test_commands_are_separated(self):
        commands = find_commands(parse(demo())[0])
        self.assertEqual([c.params for c in commands], [[3], [3, 4, 5], [3]])
        self.assertEqual([len(c.ops) for c in commands], [3, 6, 5])


    def commands(self, values):
        log = Log()
        log.connect()
        log.discover()
        for v in values:
            log.write(v)
        return find_commands(parse(log.data)[0])

    def test_counter_and_late_checksum(self):
        # Header with a message counter, then a payload with its own checksum.
        payloads = [b"\x3b\x23\0\0", b"\x3b\x24\0\0"] * 4 + [bytes([0x3B, 0xA1, h, 100]) for h in (0, 20, 40, 60, 80, 120, 160, 200)]
        commands = self.commands([bytes([0, n, 0x80, 0]) + p + checksums.sum8(p) for n, p in enumerate(payloads, 1)])
        self.assertEqual({c.counter for c in commands}, {1})
        self.assertEqual({c.checksum.func for c in commands}, {checksums.sum8})
        self.assertEqual(commands[-1].params, [6])

    def test_slider_is_not_a_counter(self):
        command, = self.commands([bytes([0x7E, 1, v]) for v in range(20)])
        self.assertEqual((command.counter, command.params), (None, [2]))

    def test_effects_tried_in_order_are_not_a_counter(self):
        commands = self.commands([bytes([0x69, 0x96, 3, kind, n, 1]) for kind in (4, 3) for n in range(10)])
        self.assertEqual({c.counter for c in commands}, {None})

    def test_primary_colors_stay_one_command(self):
        colors = [(127, 0, 0, 127), (0, 127, 0, 127), (0, 0, 127, 127), (255, 255, 255, 255), (255, 0, 0, 255)]
        command, = self.commands([b"\x69\x96\5\2" + bytes(c) for c in colors])
        self.assertIsNone(command.checksum)

    def test_encryption_warning(self):
        rng = random.Random(4)
        for make, expected in ((lambda: rng.randbytes(16), True), (lambda: b"\x7e" + rng.randbytes(15), False)):
            log = Log()
            log.connect()
            for _ in range(6):
                log.write(make())
            self.assertEqual(looks_encrypted(parse(log.data)[0]), expected)


class Driver(unittest.TestCase):
    def load(self, commands):
        module = types.ModuleType("lamp")
        exec(compile(driver(LAMP, commands, "lamp.py"), "lamp.py", "exec"), module.__dict__)
        return module

    def test_rebuilds_every_original_message(self):
        commands = find_commands(parse(demo())[0])
        module = self.load(commands)
        for c in commands:
            for o in c.ops:
                self.assertEqual(getattr(module, c.name)(*(o.value[i] for i in c.params)), o.value)

    def test_counter_restarts_in_the_driver(self):
        log = Log()
        log.connect()
        log.discover()
        for n in range(1, 9):
            log.write(bytes([n, 0x3B, n % 2]))
        command, = find_commands(parse(log.data)[0])
        module = self.load([command])
        self.assertEqual([module.command_1(1), module.command_1(0)], [b"\1\x3b\1", b"\2\x3b\0"])

    def test_builds_a_message_never_seen(self):
        module = self.load(find_commands(parse(demo())[0]))
        body = bytes([0x7E, 5, 3, 1, 2, 3])
        self.assertEqual(module.command_2(1, 2, 3), body + bytes([sum(body) & 0xFF]))
        with self.assertRaises(ValueError):
            module.command_2(256, 0, 0)

    def test_sends_over_bluetooth(self):
        sent = []

        class Client:
            def __init__(self, address):
                self.address = address

            async def __aenter__(self):
                return self

            async def __aexit__(self, *_):
                pass

            async def write_gatt_char(self, uuid, data, response):
                sent.append((self.address, uuid, data, response))

        module = self.load(find_commands(parse(demo())[0]))
        with mock.patch.dict(sys.modules, bleak=types.SimpleNamespace(BleakClient=Client)):
            module.main(["command_2", "255", "0", "0x00"])
        self.assertEqual(sent, [(LAMP, UUID, COLOR[0], False)])


class Cli(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def save(self, data, name="a.log"):
        (self.dir / name).write_bytes(data)
        return self.dir / name

    def test_bugreport_zip_and_no_overwrite(self):
        path = self.dir / "bugreport.zip"
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("FS/data/misc/bluetooth/logs/btsnoop_hci.log", demo())
        out = self.dir / "lamp.py"
        self.assertEqual(cli(path, "-o", out)[0], 0)
        before = out.read_text(encoding="utf-8")
        code, _, err = cli(path, "-o", out)
        self.assertEqual((code, out.read_text(encoding="utf-8")), (1, before))
        self.assertIn("already exists", err)

    def test_missing_uuid_is_explained(self):
        log = Log()
        log.connect()
        log.write(b"\1\2\3")
        code, out, err = cli(self.save(log.data), "-o", self.dir / "x.py")
        self.assertEqual(code, 1)
        self.assertIn("handle 0x000E", out)
        self.assertIn("cached", err)
        self.assertFalse((self.dir / "x.py").exists())

    def test_two_devices(self):
        log = Log()
        for conn, address in ((0x40, LAMP), (0x41, "AA:BB:CC:DD:EE:FF")):
            log.connect(conn, address)
            log.discover(conn=conn)
            log.write(b"\1\2\3", conn=conn)
        path = self.save(log.data)
        self.assertIn("--device", cli(path, "-o", self.dir / "x.py")[2])
        self.assertEqual(cli(path, "-d", LAMP.lower(), "-o", self.dir / "x.py")[0], 0)

    def test_nothing_found(self):
        self.assertIn("no command found", cli(self.save(Log().data))[2])


if __name__ == "__main__":
    unittest.main()
