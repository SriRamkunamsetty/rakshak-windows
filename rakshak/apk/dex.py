"""Small, fast DEX reader: which method calls which API, and which strings each method loads."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

# Instruction width in 16-bit units, by opcode (Dalvik bytecode specification).
_WIDTHS = [1] * 256
for _width, _ranges in {
    2: ((0x02,), (0x05,), (0x08,), (0x13,), (0x15, 0x16), (0x19, 0x1A), (0x1C,), (0x1F, 0x20),
        (0x22, 0x23), (0x29,), (0x2D, 0x3D), (0x44, 0x6D), (0x90, 0xAF), (0xD0, 0xE2),
        (0xFE, 0xFF)),
    3: ((0x03,), (0x06,), (0x09,), (0x14,), (0x17,), (0x1B,), (0x24, 0x26), (0x2A, 0x2C),
        (0x6E, 0x72), (0x74, 0x78), (0xFC, 0xFD)),
    4: ((0xFA, 0xFB),),
    5: ((0x18,),),
}.items():
    for _span in _ranges:
        for _op in range(_span[0], _span[-1] + 1):
            _WIDTHS[_op] = _width


class DexError(ValueError):
    """The file is not a readable DEX."""


@dataclass
class DexFile:
    classes: list[str] = field(default_factory=list)
    strings: list[str] = field(default_factory=list)
    calls: dict[str, set[str]] = field(default_factory=dict)  # callee -> callers
    string_users: dict[str, set[str]] = field(default_factory=dict)  # string -> callers
    empty_trust_checks: list[str] = field(default_factory=list)
    method_count: int = 0


def _uleb(data: bytes, pos: int) -> tuple[int, int]:
    value = shift = 0
    while True:
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            return value, pos
        shift += 7
        if shift > 28:
            raise DexError("Bad number encoding")


def parse(data: bytes) -> DexFile:
    """Parse one classes.dex. Raises DexError for malformed input."""
    if len(data) < 0x70 or data[:4] != b"dex\n":
        raise DexError("Not a DEX file")
    try:
        return _parse(data)
    except (IndexError, struct.error) as error:
        raise DexError("Truncated or malformed DEX") from error


def _parse(data: bytes) -> DexFile:
    (n_str, o_str, n_type, o_type, _, _, _, _, n_meth, o_meth, n_class, o_class) = \
        struct.unpack_from("<12I", data, 0x38)
    if max(n_str, n_type, n_meth, n_class) > len(data) // 4:
        raise DexError("Impossible table size")
    result = DexFile(method_count=n_meth)
    for offset in struct.unpack_from(f"<{n_str}I", data, o_str):
        _, start = _uleb(data, offset)
        end = data.find(0, start)
        if end < 0:
            raise DexError("Unterminated string entry")
        result.strings.append(data[start:end].decode("utf-8", "replace"))
    types = [result.strings[i] for i in struct.unpack_from(f"<{n_type}I", data, o_type)]
    methods: list[str] = []
    for i in range(n_meth):
        class_idx, _, name_idx = struct.unpack_from("<HHI", data, o_meth + 8 * i)
        methods.append(f"{types[class_idx]}->{result.strings[name_idx]}")
    for i in range(n_class):
        fields = struct.unpack_from("<8I", data, o_class + 32 * i)
        result.classes.append(types[fields[0]])
        if fields[6]:
            _read_class(data, fields[6], methods, result)
    return result


def _read_class(data: bytes, pos: int, methods: list[str], result: DexFile) -> None:
    counts = []
    for _ in range(4):
        value, pos = _uleb(data, pos)
        counts.append(value)
    for _ in range(counts[0] + counts[1]):  # skip fields
        _, pos = _uleb(data, pos)
        _, pos = _uleb(data, pos)
    for group in counts[2:]:
        index = 0
        for _ in range(group):
            diff, pos = _uleb(data, pos)
            _, pos = _uleb(data, pos)
            code, pos = _uleb(data, pos)
            index += diff
            if code:
                _read_code(data, code, methods[index], methods, result)


def _read_code(data: bytes, offset: int, caller: str, methods: list[str],
               result: DexFile) -> None:
    size = struct.unpack_from("<I", data, offset + 12)[0]
    units = struct.unpack_from(f"<{size}H", data, offset + 16)
    has_call_or_throw = False
    pos = 0
    while pos < size:
        unit = units[pos]
        op = unit & 0xFF
        if op == 0 and unit:  # switch and array payload tables are data, not code
            if unit == 0x0100:
                pos += units[pos + 1] * 2 + 4
            elif unit == 0x0200:
                pos += units[pos + 1] * 4 + 2
            elif unit == 0x0300:
                count = units[pos + 2] | units[pos + 3] << 16
                pos += (count * units[pos + 1] + 1) // 2 + 4
            else:
                pos += 1
            continue
        if op == 0x27:  # throw
            has_call_or_throw = True
        if 0x6E <= op <= 0x72 or 0x74 <= op <= 0x78:
            has_call_or_throw = True
            result.calls.setdefault(methods[units[pos + 1]], set()).add(caller)
        elif op in (0x1A, 0x1B):
            index = units[pos + 1] | (units[pos + 2] << 16 if op == 0x1B else 0)
            result.string_users.setdefault(result.strings[index], set()).add(caller)
        pos += _WIDTHS[op]
    if caller.endswith("->checkServerTrusted") and not has_call_or_throw:
        result.empty_trust_checks.append(caller)
