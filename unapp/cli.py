import argparse
import sys
from collections import defaultdict
from pathlib import Path

from .analyze import find_commands, looks_encrypted
from .capture import NOTIFICATIONS, CaptureError, parse, read_file
from .generate import driver


def pattern(c):
    out = [f"{b:02X}" for b in c.template]
    for i in c.params:
        out[i] = f"[b{i}]"
    if c.counter is not None:
        out[c.counter] = "nn"
    if c.checksum:
        for i in range(c.checksum.pos, c.checksum.pos + c.checksum.width):
            out[i] = "ck"
    return " ".join(out)


def show(device, ops, commands):
    replies = sum(o.kind in NOTIFICATIONS.values() for o in ops)
    print(f"{device}: {len(commands)} command{'' if len(commands) == 1 else 's'}, {replies} notification{'' if replies == 1 else 's'}")
    if looks_encrypted(ops):
        print("  warning: these messages look encrypted, their bytes cannot be explained, only replayed")
    for c in commands:
        times = ", ".join(f"{o.time:.1f}s" for o in c.ops[:5]) + (", ..." if len(c.ops) > 5 else "")
        print(f"\n  {c.name}  {pattern(c)}")
        print(f"    sent at   {times}")
        for i in c.params:
            values = sorted({o.value[i] for o in c.ops})
            text = " or ".join(map(str, values)) if len(values) < 4 else f"{values[0]}..{values[-1]}"
            print(f"    b{i:<8} {text}")
        if c.counter is not None:
            print(f"    counter   byte {c.counter} goes up by one with every message")
        if c.checksum:
            print(f"    checksum  {c.checksum.func.__name__} over bytes {c.checksum.start}-{c.checksum.pos - 1}")
        print(f"    to        {c.ops[0].uuid or f'handle 0x{c.ops[0].handle:04X} (UUID not in this capture)'}")
    print()


def run(args):
    ops, truncated = parse(read_file(args.capture))
    if truncated:
        print(f"warning: {truncated} truncated packets skipped, set the snoop log to 'Enabled', not 'Filtered'",
              file=sys.stderr)
    by_device = defaultdict(list)
    for o in ops:
        by_device[o.device].append(o)
    found = {d: find_commands(o) for d, o in by_device.items()
             if not args.device or d.lower() == args.device.lower()}
    found = {d: c for d, c in found.items() if c}
    if not found:
        raise CaptureError("no command found: record again while using the app"
                           + (f" (devices seen: {', '.join(by_device)})" if by_device else ""))
    for device, commands in found.items():
        show(device, by_device[device], commands)
    if not args.output:
        return
    if len(found) > 1:
        raise CaptureError("several devices in this capture: choose one with --device")
    (device, commands), = found.items()
    if device.startswith("unknown"):
        raise CaptureError("the capture starts after the connection: record again, then connect")
    if any(c.ops[0].uuid is None for c in commands):
        raise CaptureError("characteristic UUIDs are missing because Android cached them: "
                           "forget the device, restart Bluetooth, then record again")
    out = Path(args.output)
    try:
        with open(out, "x", encoding="utf-8") as f:
            f.write(driver(device, commands, out.name))
    except FileExistsError:
        raise CaptureError(f"{out} already exists, not overwriting it") from None
    print(f"driver written to {out}")


def main(argv=None):
    p = argparse.ArgumentParser(prog="unapp", description="Control a Bluetooth gadget without its app.")
    p.add_argument("capture", help="btsnoop_hci.log, or the zip made by `adb bugreport`")
    p.add_argument("-d", "--device", help="only this Bluetooth address")
    p.add_argument("-o", "--output", help="write a Python driver to this file")
    try:
        run(p.parse_args(argv))
    except (CaptureError, OSError) as e:
        print(f"unapp: {e}", file=sys.stderr)
        return 1
    return 0
