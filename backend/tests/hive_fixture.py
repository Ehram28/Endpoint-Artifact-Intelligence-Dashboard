"""Minimal registry hive (regf) writer for test fixtures.

Builds an NTUSER/SYSTEM-style hive with nk/vk/lf cells. The output
was cross-validated during development against two independent
parsers (python-registry, which the app uses, and regipy). Test-only
code — the application never writes hives.
"""
from __future__ import annotations

import struct
from datetime import datetime, timezone

EPOCH_DIFF = 11644473600


def _filetime(dt: datetime) -> int:
    return int((dt.timestamp() + EPOCH_DIFF) * 10_000_000)


class _Cell:
    def __init__(self, data: bytes):
        self.data = data
        self.offset = 0  # offset relative to hbin data start


class HiveBuilder:
    """Tree of keys: {name: {"values": {vname: (type, bytes)}, "keys": {...}, "ts": dt}}"""

    def __init__(self, root_name="$$$PROTO.HIV"):
        self.root = {"name": root_name, "values": {}, "keys": {}, "ts": datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)}

    def add_key(self, path: str, ts: datetime | None = None) -> dict:
        node = self.root
        for part in path.split("\\"):
            node = node["keys"].setdefault(
                part, {"name": part, "values": {}, "keys": {}, "ts": ts or self.root["ts"]}
            )
            if ts:
                node["ts"] = ts
        return node

    def set_value(self, path: str, name: str, vtype: int, data: bytes, ts=None):
        node = self.add_key(path, ts=ts) if path else self.root
        node["values"][name] = (vtype, data)

    # -- serialisation -------------------------------------------------
    def build(self) -> bytes:
        cells: list[_Cell] = []

        def alloc(data: bytes) -> _Cell:
            cell = _Cell(data)
            cells.append(cell)
            return cell

        # Build node cells bottom-up; offsets patched after layout.
        # We emit placeholder cells and rewrite data once offsets known.
        node_cells: dict[int, _Cell] = {}
        list_cells: dict[int, _Cell] = {}
        value_cells: dict[tuple[int, str], _Cell] = {}
        data_cells: dict[tuple[int, str], _Cell] = {}
        value_list_cells: dict[int, _Cell] = {}

        def walk(node: dict):
            node_cells[id(node)] = alloc(b"")
            if node["keys"]:
                list_cells[id(node)] = alloc(b"")
                for child in node["keys"].values():
                    walk(child)
            if node["values"]:
                value_list_cells[id(node)] = alloc(b"")
                for vname, (vtype, data) in node["values"].items():
                    value_cells[(id(node), vname)] = alloc(b"")
                    if len(data) > 4:
                        data_cells[(id(node), vname)] = alloc(data)

        walk(self.root)

        # Layout: hbin data area; each cell = int32 size (negative) + data, 8-aligned.
        offset = 0
        for cell in cells:
            cell.offset = offset
            size = 4 + len(cell.data)
            size = (size + 7) & ~7
            offset += size
        # second pass after real data sizes known (placeholders are empty!)
        # -> compute data first with dummy offsets to get sizes, then layout, then rebuild.
        def render_node(node: dict, parent_offset: int) -> None:
            ascii_name = all(ord(c) < 128 for c in node["name"])
            name = node["name"].encode("ascii") if ascii_name else node["name"].encode("utf-16-le")
            flags = 0x002C if node is self.root else (0x0020 if ascii_name else 0x0000)
            subkeys = list(node["keys"].values())
            values = list(node["values"].items())
            nk = b"nk"
            nk += struct.pack("<H", flags)
            nk += struct.pack("<Q", _filetime(node["ts"]))  # last write
            nk += struct.pack("<I", 0)  # access bits
            nk += struct.pack("<I", parent_offset)
            nk += struct.pack("<I", len(subkeys))
            nk += struct.pack("<I", 0)  # volatile subkeys
            nk += struct.pack("<I", list_cells[id(node)].offset if subkeys else 0xFFFFFFFF)
            nk += struct.pack("<I", 0xFFFFFFFF)
            nk += struct.pack("<I", len(values))
            nk += struct.pack("<I", value_list_cells[id(node)].offset if values else 0xFFFFFFFF)
            nk += struct.pack("<I", 0xFFFFFFFF)  # sk
            nk += struct.pack("<I", 0xFFFFFFFF)  # classname
            nk += struct.pack("<IIII", 0, 0, 0, 0)  # max name/class/value sizes
            nk += struct.pack("<I", 0)  # workvar
            nk += struct.pack("<H", len(name))
            nk += struct.pack("<H", 0)  # class length
            assert len(nk) == 0x4C, len(nk)
            node_cells[id(node)].data = nk + name
            if subkeys:
                lf = struct.pack("<2sH", b"lf", len(subkeys))
                for child in subkeys:
                    hint = child["name"].upper().encode("ascii", "ignore")[:4].ljust(4, b"\x00")
                    lf += struct.pack("<I", node_cells[id(child)].offset) + hint
                list_cells[id(node)].data = lf
                for child in subkeys:
                    render_node(child, node_cells[id(node)].offset)
            if values:
                value_list_cells[id(node)].data = b"".join(
                    struct.pack("<I", value_cells[(id(node), vname)].offset)
                    for vname, _ in values
                )
                for vname, (vtype, data) in values:
                    ascii_v = all(ord(c) < 128 for c in vname)
                    vname_bytes = vname.encode("ascii") if ascii_v else vname.encode("utf-16-le")
                    if len(data) <= 4:
                        data_field = struct.unpack("<I", data.ljust(4, b"\x00"))[0]
                        data_size = len(data) | 0x80000000
                    else:
                        data_field = data_cells[(id(node), vname)].offset
                        data_size = len(data)
                    vk = struct.pack(
                        "<2sHIIIHH", b"vk", len(vname_bytes), data_size,
                        data_field, vtype, 1 if ascii_v else 0, 0,
                    )
                    assert len(vk) == 0x14
                    value_cells[(id(node), vname)].data = vk + vname_bytes

        # Two-pass: render with zero offsets to size cells, layout, render again.
        render_node(self.root, 0xFFFFFFFF)
        offset = 0x20  # cell offsets are relative to the first hbin start
        for cell in cells:
            cell.offset = offset
            size = (4 + len(cell.data) + 7) & ~7
            offset += size
        render_node(self.root, 0xFFFFFFFF)
        # Sizes unchanged by offset patching, layout still valid.
        hbin_data_size = offset - 0x20
        hbin_total = 0x20 + hbin_data_size
        hbin_total = (hbin_total + 0xFFF) & ~0xFFF

        body = bytearray()
        for cell in cells:
            size = (4 + len(cell.data) + 7) & ~7
            body += struct.pack("<i", -size)
            body += cell.data
            body += b"\x00" * (size - 4 - len(cell.data))
        assert len(body) == hbin_data_size

        hbin = bytearray(hbin_total)
        hbin[0:4] = b"hbin"
        struct.pack_into("<I", hbin, 4, 0)  # offset of this hbin
        struct.pack_into("<I", hbin, 8, hbin_total)
        struct.pack_into("<I", hbin, 0x14, 0x20)  # first cell offset? (reserved-ish)
        hbin[0x20:0x20 + len(body)] = body
        # free space cell after used data
        free_at = 0x20 + len(body)
        if hbin_total - free_at >= 8:
            struct.pack_into("<i", hbin, free_at, hbin_total - free_at)

        header = bytearray(0x1000)
        header[0:4] = b"regf"
        struct.pack_into("<I", header, 4, 1)   # primary seq
        struct.pack_into("<I", header, 8, 1)   # secondary seq
        struct.pack_into("<Q", header, 12, _filetime(self.root["ts"]))
        struct.pack_into("<I", header, 20, 1)  # major
        struct.pack_into("<I", header, 24, 5)  # minor
        struct.pack_into("<I", header, 28, 0)  # type
        struct.pack_into("<I", header, 32, 1)  # format
        struct.pack_into("<I", header, 36, node_cells[id(self.root)].offset)  # root cell
        struct.pack_into("<I", header, 40, hbin_total)  # hive bins data size
        struct.pack_into("<I", header, 44, 1)  # clustering factor
        fname = "NTUSER.DAT".encode("utf-16-le")
        header[48:48 + len(fname)] = fname
        checksum = 0
        for i in range(0, 0x1FC, 4):
            checksum ^= struct.unpack_from("<I", header, i)[0]
        if checksum == 0xFFFFFFFF:
            checksum = 0xFFFFFFFE
        elif checksum == 0:
            checksum = 1
        struct.pack_into("<I", header, 0x1FC, checksum)
        return bytes(header) + bytes(hbin)
