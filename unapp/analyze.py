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
    counter: int | None = None  # index of a byte that goes up by one with every message

    @property
    def template(self):
        return self.ops[0].value

    @property
    def values(self):
        """Distinct parameter values, in the order they were seen."""
        return list(dict.fromkeys(tuple(o.value[i] for i in self.params) for o in self.ops))


def find_checksum(messages):
    """Find a checksum that holds for every message.

    Needs 3 distinct messages to rule out luck. A message whose checksum also appears in the covered bytes
    proves nothing: in (127, 0, 0, 127) the last byte could just as well be a copy of the first.
    """
    messages = list(dict.fromkeys(messages))
    size = len(messages[0])
    for func in checksums.ALL:
        width = len(func(b""))
        for footer in (0, 1):
            pos = size - footer - width
            if footer and len({m[-1] for m in messages}) > 1:
                continue
            for start in range(pos - 1):
                if len({m[start:pos] for m in messages if m[pos:pos + width] not in m[start:pos]}) < 3:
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
    """Separate different commands: split only when it makes the description shorter.

    Only the first changing byte can tell commands apart: the ones after it are its parameters.
    """
    changing = varying(messages, skip)
    if not changing:
        return [messages]
    groups = defaultdict(list)
    for m in messages:
        groups[m[changing[0]]].append(m)
    if sum(cost(g, skip) for g in groups.values()) >= cost(messages, skip):
        return [messages]
    return [part for g in groups.values() for part in split(g, skip)]


def without(message, i):
    return message if i is None else message[:i] + b"\0" + message[i + 1:]


def find_counter(messages):
    """Find a byte that goes up by one with every message, whatever the message is."""
    for i in range(min(map(len, messages))):
        rest = [without(m, i) for m in messages]
        steps = [(b[i] - a[i]) % 256 == 1 for a, b in zip(messages, messages[1:])]
        # A slider or a list of effects also counts up. Only a counter keeps going when the command changes.
        across = [s for s, a, b in zip(steps, rest, rest[1:]) if a != b]
        repeated = len(set(rest)) < len(set(messages))
        if repeated and len(across) >= 3 and all(sum(s) >= 0.75 * len(s) for s in (steps, across)):
            return i
    return None


def looks_encrypted(ops):
    """Block-cipher sized messages that have no byte in common."""
    groups = defaultdict(set)
    for o in ops:
        if o.kind in WRITES.values() and o.value and len(o.value) % 16 == 0:
            groups[o.handle, len(o.value)].add(o.value)
    return any(len(g) > 3 and len(varying(list(g), ())) == size for (_, size), g in groups.items())


def find_commands(ops):
    """Group the writes of one device into commands, ordered by first use."""
    groups = defaultdict(list)
    for o in ops:
        # Writes that only switch notifications on or off are Bluetooth plumbing, not commands.
        plumbing = o.uuid is None and o.value in (b"\0\0", b"\1\0", b"\2\0")
        if o.kind in WRITES.values() and o.value and not plumbing:
            groups[o.handle, len(o.value)].append(o)
    by_handle = defaultdict(list)
    for o in sorted((o for g in groups.values() for o in g), key=lambda o: o.time):
        by_handle[o.handle].append(o.value)
    counters = {handle: find_counter(messages) for handle, messages in by_handle.items()}
    found = []
    for (handle, _), group in groups.items():
        counter = counters[handle]
        messages = list(dict.fromkeys(o.value for o in group))
        check = find_checksum(messages)
        skip = range(check.pos, check.pos + check.width) if check else ()
        for part in split(list(dict.fromkeys(without(m, counter) for m in messages)), skip):
            same = [o for o in group if without(o.value, counter) in part]
            found.append(Command("", same, varying(part, skip), check, counter))
    found.sort(key=lambda c: c.ops[0].time)
    for n, c in enumerate(found, 1):
        c.name = f"command_{n}"
    return found
