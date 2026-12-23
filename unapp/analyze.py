"""Turn raw writes into commands: constant bytes, parameters, checksum."""
from collections import defaultdict
from dataclasses import dataclass
from typing import Callable

from . import checksums
from .capture import WRITES


@dataclass
class Checksum:
    func: Callable
    start: int  # first covered byte
    pos: int    # where the checksum sits
    width: int


@dataclass
class Command:
    name: str
    ops: list
    params: list  # indexes of the bytes that change
    checksum: Checksum | None

    @property
    def template(self):
        return self.ops[0].value

    @property
    def values(self):
        """Distinct parameter values, in the order they were seen."""
        return list(dict.fromkeys(tuple(o.value[i] for i in self.params) for o in self.ops))


def find_checksum(messages):
    """Find a checksum that holds for every message. Needs 3 distinct messages to rule out luck."""
    messages = list(dict.fromkeys(messages))
    size = len(messages[0])
    for func in checksums.ALL:
        width = len(func(b""))
        for footer in (0, 1):
            pos = size - footer - width
            if footer and len({m[-1] for m in messages}) > 1:
                continue
            for start in (0, 1, 2):
                if pos - start < 2 or len({m[start:pos] for m in messages}) < 3:
                    continue
                if len({m[pos:pos + width] for m in messages}) > 1 and all(
                    func(m[start:pos]) == m[pos:pos + width] for m in messages
                ):
                    return Checksum(func, start, pos, width)
    return None


def varying(messages, skip):
    return [i for i in range(len(messages[0])) if i not in skip and len({m[i] for m in messages}) > 1]


def cost(messages, skip):
    """Bytes needed to describe a group: one template, plus the changing bytes of each message."""
    return len(messages[0]) + len(messages) * len(varying(messages, skip))


def split(messages, skip):
    """Separate different commands: split on a byte only when it makes the description shorter."""
    best, groups = cost(messages, skip), None
    for i in varying(messages, skip):
        by_value = defaultdict(list)
        for m in messages:
            by_value[m[i]].append(m)
        total = sum(cost(g, skip) for g in by_value.values())
        if total < best:
            best, groups = total, list(by_value.values())
    if groups is None:
        return [messages]
    return [part for g in groups for part in split(g, skip)]


def find_commands(ops):
    """Group the writes of one device into commands, ordered by first use."""
    groups = defaultdict(list)
    for o in ops:
        # Writes that only switch notifications on or off are Bluetooth plumbing, not commands.
        plumbing = o.uuid is None and o.value in (b"\0\0", b"\1\0", b"\2\0")
        if o.kind in WRITES.values() and o.value and not plumbing:
            groups[o.handle, len(o.value)].append(o)
    found = []
    for group in groups.values():
        messages = list(dict.fromkeys(o.value for o in group))
        check = find_checksum(messages)
        skip = range(check.pos, check.pos + check.width) if check else ()
        for part in split(messages, skip):
            found.append(Command("", [o for o in group if o.value in part], varying(part, skip), check))
    found.sort(key=lambda c: c.ops[0].time)
    for n, c in enumerate(found, 1):
        c.name = f"command_{n}"
    return found
