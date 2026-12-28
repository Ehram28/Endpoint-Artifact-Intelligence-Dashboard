"""Microsoft Xpress Huffman (LZ77+Huffman) codec — pure Python.

Implements the [MS-XCA] decompression algorithm used for MAM-compressed
Prefetch files (COMPRESSION_FORMAT_XPRESS_HUFF): the compressed stream is
a series of blocks, each decoding to at most 64 KiB. Every block starts
with a 256-byte table holding the 4-bit canonical Huffman code lengths
of all 512 symbols (0-255 literals, 256 end-of-stream / match, 257-511
matches), followed by a bit stream read in 16-bit little-endian units
through a 32-bit register, codes consumed most-significant-bit first.

A matching compressor is included so tests (and sample-data generation)
can build valid MAM fixtures from known plaintext.
"""

from __future__ import annotations

import struct

BLOCK_SIZE = 65536
_ALPHABET = 512
_MAX_CODE_LENGTH = 15
_TABLE_BYTES = 256


class XpressError(ValueError):
    """Raised when Xpress Huffman data is corrupt or truncated."""


# ----------------------------------------------------------------------
# Decompression
# ----------------------------------------------------------------------

def _build_decoding_table(lengths: list[int]) -> list[tuple[int, int]]:
    """Canonical Huffman decoding table indexed by the next 15 bits.

    Follows the [MS-XCA] table-construction method: symbols sorted by
    (bit length, symbol value), each occupying 2^(15-length) entries.
    """
    table: list[tuple[int, int]] = [(-1, 0)] * (1 << _MAX_CODE_LENGTH)
    entry = 0
    for bit_length in range(1, _MAX_CODE_LENGTH + 1):
        for symbol in range(_ALPHABET):
            if lengths[symbol] != bit_length:
                continue
            count = 1 << (_MAX_CODE_LENGTH - bit_length)
            if entry + count > len(table):
                raise XpressError("Huffman code lengths over-subscribe the code space")
            for i in range(entry, entry + count):
                table[i] = (symbol, bit_length)
            entry += count
    if entry != len(table):
        raise XpressError("Huffman code lengths do not form a complete code")
    return table


class _BitReader:
    """32-bit register fed by 16-bit little-endian units, per [MS-XCA].

    ``next_bits`` is top-aligned: the next stream bit is bit 31.
    ``extra_bit_count`` tracks how many bits beyond the first 16 are
    valid, exactly as in the spec pseudocode. Reads past the end of the
    input yield zero units (the compressor pads the final block), but
    the caller bounds output by the expected decompressed size.
    """

    def __init__(self, data: bytes, pos: int):
        self.data = data
        self.pos = pos
        self.next_bits = self._read16() << 16
        self.next_bits |= self._read16()
        self.extra_bit_count = 16

    def _read16(self) -> int:
        chunk = self.data[self.pos : self.pos + 2]
        self.pos += 2
        if len(chunk) < 2:
            chunk = chunk + b"\x00" * (2 - len(chunk))
        return struct.unpack("<H", chunk)[0]

    def consume(self, bit_count: int) -> None:
        self.next_bits = (self.next_bits << bit_count) & 0xFFFFFFFF
        self.extra_bit_count -= bit_count
        if self.extra_bit_count < 0:
            self.next_bits |= self._read16() << (-self.extra_bit_count)
            self.extra_bit_count += 16

    def peek15(self) -> int:
        return self.next_bits >> (32 - 15)

    def take_bits(self, bit_count: int) -> int:
        """Read *bit_count* raw bits (match offset extra bits)."""
        if bit_count == 0:
            return 0
        value = self.next_bits >> (32 - bit_count)
        self.consume(bit_count)
        return value

    def read_byte(self) -> int:
        """Byte-aligned read (match length escape), per the spec."""
        if self.pos >= len(self.data):
            raise XpressError("unexpected end of compressed data (length byte)")
        value = self.data[self.pos]
        self.pos += 1
        return value

    def read_u16(self) -> int:
        if self.pos + 2 > len(self.data):
            raise XpressError("unexpected end of compressed data (length word)")
        value = struct.unpack_from("<H", self.data, self.pos)[0]
        self.pos += 2
        return value


def decompress_xpress_huffman(data: bytes, uncompressed_size: int) -> bytes:
    """Decompress a bare Xpress Huffman stream to *uncompressed_size* bytes."""
    if uncompressed_size < 0:
        raise XpressError("negative uncompressed size")
    output = bytearray()
    pos = 0
    while len(output) < uncompressed_size:
        if len(data) - pos < _TABLE_BYTES:
            raise XpressError(
                "compressed data ends before the expected decompressed size"
            )
        lengths: list[int] = []
        for byte in data[pos : pos + _TABLE_BYTES]:
            lengths.append(byte & 0x0F)
            lengths.append(byte >> 4)
        table = _build_decoding_table(lengths)
        reader = _BitReader(data, pos + _TABLE_BYTES)
        block_end = min(len(output) + BLOCK_SIZE, uncompressed_size)

        while len(output) < block_end:
            symbol, code_length = table[reader.peek15()]
            if symbol < 0:
                raise XpressError("invalid Huffman code in stream")
            reader.consume(code_length)
            if symbol < 256:
                output.append(symbol)
                continue
            # Symbol 256 is end-of-stream only once the expected output
            # is complete (handled by the loop condition); otherwise it
            # is the (length 3, offset 1) match, like any other match.
            match = symbol - 256
            match_length = match % 16
            offset_bit_length = match // 16
            if match_length == 15:
                match_length = reader.read_byte()
                if match_length == 255:
                    match_length = reader.read_u16()
                    if match_length < 15:
                        raise XpressError("invalid extended match length")
                    match_length -= 15
                match_length += 15
            match_length += 3
            match_offset = reader.take_bits(offset_bit_length) + (
                1 << offset_bit_length
            )
            if match_offset > len(output):
                raise XpressError(
                    f"match offset {match_offset} beyond output produced "
                    f"({len(output)} bytes)"
                )
            if len(output) + match_length > uncompressed_size:
                raise XpressError("match overruns the expected decompressed size")
            start = len(output) - match_offset
            for i in range(match_length):
                output.append(output[start + i])
        pos = reader.pos
    return bytes(output)


# ----------------------------------------------------------------------
# Compression (fixture generation; greedy LZ77 + package-merge Huffman)
# ----------------------------------------------------------------------

def _package_merge_lengths(freqs: list[int], max_length: int) -> list[int]:
    """Length-limited Huffman code lengths via package-merge.

    Symbols with zero frequency get length 0. The result is a complete
    code (Kraft sum 1) whenever at least two symbols are used.
    """
    symbols = [s for s, f in enumerate(freqs) if f > 0]
    lengths = [0] * len(freqs)
    if not symbols:
        return lengths
    if len(symbols) == 1:
        lengths[symbols[0]] = 1
        # A complete code needs a second leaf; give the end-of-stream
        # symbol (256) a code too if it is not the one used.
        other = 256 if symbols[0] != 256 else 0
        lengths[other] = 1
        return lengths

    # Each item: (weight, [symbols in package]).
    leaves = sorted((freqs[s], [s]) for s in symbols)
    packages: list[tuple[int, list[int]]] = []
    for _ in range(max_length):
        merged: list[tuple[int, list[int]]] = []
        i = j = 0
        # Merge leaves with packages from the previous level.
        while i < len(leaves) or j < len(packages):
            if j >= len(packages) or (
                i < len(leaves) and leaves[i][0] <= packages[j][0]
            ):
                merged.append(leaves[i])
                i += 1
            else:
                merged.append(packages[j])
                j += 1
        # Package consecutive pairs.
        packages = [
            (merged[k][0] + merged[k + 1][0], merged[k][1] + merged[k + 1][1])
            for k in range(0, len(merged) - 1, 2)
        ]
    # The 2*n-2 lightest items of the final level determine lengths:
    # each symbol's code length is how often it appears among them.
    # Recompute the final merged list the same way package-merge defines.
    items = sorted(leaves + packages, key=lambda item: item[0])
    for _, members in items[: 2 * len(symbols) - 2]:
        for symbol in members:
            lengths[symbol] += 1
    return lengths


def _canonical_codes(lengths: list[int]) -> dict[int, tuple[int, int]]:
    """Assign canonical codes: symbol -> (code value, bit length)."""
    codes: dict[int, tuple[int, int]] = {}
    code = 0
    for bit_length in range(1, _MAX_CODE_LENGTH + 1):
        for symbol in range(_ALPHABET):
            if lengths[symbol] == bit_length:
                codes[symbol] = (code, bit_length)
                code += 1
        code <<= 1
    return codes


def _lz77_parse(block: bytes) -> list[tuple]:
    """Greedy LZ77: list of ('lit', byte) / ('match', offset, length)."""
    tokens: list[tuple] = []
    index: dict[bytes, list[int]] = {}
    pos = 0
    n = len(block)
    while pos < n:
        best_offset = best_length = 0
        if pos + 3 <= n:
            candidates = index.get(block[pos : pos + 3], [])
            for cand in reversed(candidates[-8:]):
                offset = pos - cand
                if offset == 0 or offset > 65535:
                    continue
                length = 0
                while (
                    pos + length < n
                    and block[cand + length] == block[pos + length]
                ):
                    length += 1
                if length > best_length:
                    best_offset, best_length = offset, length
        if best_length >= 3:
            tokens.append(("match", best_offset, best_length))
            for p in range(pos, min(pos + best_length, n - 2)):
                index.setdefault(block[p : p + 3], []).append(p)
            pos += best_length
        else:
            tokens.append(("lit", block[pos]))
            if pos + 3 <= n:
                index.setdefault(block[pos : pos + 3], []).append(pos)
            pos += 1
    return tokens


def _match_symbol(offset: int, length: int) -> tuple[int, int, int]:
    """Return (symbol, offset_bit_length, offset_extra_value)."""
    offset_bit_length = offset.bit_length() - 1
    length_slot = min(length - 3, 15)
    symbol = 256 + offset_bit_length * 16 + length_slot
    return symbol, offset_bit_length, offset - (1 << offset_bit_length)


class _BlockWriter:
    """Bit writer that mirrors the decoder's read-ahead.

    Match-length escape bytes are byte-aligned reads interleaved with
    the bit stream: the decoder reads them at its current input
    position, which is ahead of the bits it has consumed (32-bit
    register). The stream is therefore assembled as a list of slots in
    decoder-read order — 16-bit units and escape payloads — with unit
    slots filled as the writer completes them. The decoder is always
    at least one unit ahead of the writer, so slot order is exact.
    """

    def __init__(self) -> None:
        self._slots: list[bytes | None] = [None, None]  # decoder preload
        self._unit_slot_indices = [0, 1]
        self._units_filled = 0
        self._bit_buffer = 0
        self._bit_count = 0
        self._decoder_extra_bits = 16

    def _decoder_consume(self, bit_count: int) -> None:
        self._decoder_extra_bits -= bit_count
        if self._decoder_extra_bits < 0:
            self._unit_slot_indices.append(len(self._slots))
            self._slots.append(None)  # decoder refills one unit
            self._decoder_extra_bits += 16

    def _emit_unit(self, unit: int) -> None:
        if self._units_filled >= len(self._unit_slot_indices):
            self._unit_slot_indices.append(len(self._slots))
            self._slots.append(None)
        slot_index = self._unit_slot_indices[self._units_filled]
        self._slots[slot_index] = struct.pack("<H", unit)
        self._units_filled += 1

    def write_bits(self, value: int, bit_count: int) -> None:
        if bit_count == 0:
            return
        self._bit_buffer = (self._bit_buffer << bit_count) | value
        self._bit_count += bit_count
        while self._bit_count >= 16:
            shift = self._bit_count - 16
            self._emit_unit((self._bit_buffer >> shift) & 0xFFFF)
            self._bit_buffer &= (1 << shift) - 1 if shift else 0
            self._bit_count -= 16

    def write_symbol(self, code: int, code_length: int) -> None:
        self.write_bits(code, code_length)
        self._decoder_consume(code_length)

    def write_escape(self, payload: bytes) -> None:
        """Place byte-aligned escape data at the decoder's read position."""
        self._slots.append(payload)

    def write_offset_bits(self, value: int, bit_count: int) -> None:
        self.write_bits(value, bit_count)
        self._decoder_consume(bit_count)

    def finish(self) -> bytes:
        if self._bit_count:
            self._emit_unit(
                (self._bit_buffer << (16 - self._bit_count)) & 0xFFFF
            )
            self._bit_buffer = 0
            self._bit_count = 0
        # Units the decoder read but the writer never filled are zero
        # padding (final-block flush), exactly as Windows emits.
        return b"".join(slot if slot is not None else b"\x00\x00" for slot in self._slots)


def _compress_block(block: bytes, final_block: bool) -> bytes:
    tokens = _lz77_parse(block)
    freqs = [0] * _ALPHABET
    encoded: list[tuple] = []
    for token in tokens:
        if token[0] == "lit":
            freqs[token[1]] += 1
            encoded.append(token)
        else:
            _, offset, length = token
            symbol, offset_bits, offset_extra = _match_symbol(offset, length)
            freqs[symbol] += 1
            encoded.append(("match", symbol, offset_bits, offset_extra, length))
    if final_block:
        freqs[256] += 1  # end-of-stream symbol

    lengths = _package_merge_lengths(freqs, _MAX_CODE_LENGTH)
    codes = _canonical_codes(lengths)

    table = bytearray(_TABLE_BYTES)
    for symbol in range(_ALPHABET):
        if symbol % 2 == 0:
            table[symbol // 2] |= lengths[symbol]
        else:
            table[symbol // 2] |= lengths[symbol] << 4

    writer = _BlockWriter()
    for token in encoded:
        if token[0] == "lit":
            code, code_length = codes[token[1]]
            writer.write_symbol(code, code_length)
        else:
            _, symbol, offset_bits, offset_extra, length = token
            code, code_length = codes[symbol]
            writer.write_symbol(code, code_length)
            if length >= 18:  # length-slot escape, read byte-aligned
                if length <= 272:
                    writer.write_escape(bytes([length - 18]))
                else:
                    writer.write_escape(b"\xff" + struct.pack("<H", length - 3))
            writer.write_offset_bits(offset_extra, offset_bits)
    if final_block:
        code, code_length = codes[256]
        writer.write_symbol(code, code_length)
    return bytes(table) + writer.finish()


def compress_xpress_huffman(data: bytes) -> bytes:
    """Compress *data* as a bare Xpress Huffman stream (64 KiB blocks)."""
    if not data:
        return b""
    out = bytearray()
    for start in range(0, len(data), BLOCK_SIZE):
        block = data[start : start + BLOCK_SIZE]
        out += _compress_block(block, final_block=start + BLOCK_SIZE >= len(data))
    return bytes(out)
