"""Bounded format readers; never execute model data."""

import struct

MAX_STACKED_PICKLES = 8

GGML_TYPE_SIZE = {0: (1, 4), 1: (1, 2), 2: (32, 18), 3: (32, 20), 6: (32, 22), 7: (32, 24), 8: (32, 34), 9: (32, 36),
                  10: (256, 84), 11: (256, 110), 12: (256, 144), 13: (256, 176), 14: (256, 210), 15: (256, 292),
                  16: (256, 66), 17: (256, 74), 18: (256, 98), 19: (256, 50), 20: (32, 18), 21: (256, 110), 22: (256, 82),
                  23: (256, 136), 24: (1, 1), 25: (1, 2), 26: (1, 4), 27: (1, 8), 28: (1, 8), 29: (256, 56), 30: (1, 2),
                  34: (256, 54), 35: (256, 66), 39: (32, 17)}

def sniff(head: bytes) -> str:
    """Name the container by content, not by extension."""
    if head[:4] == b"PK\x03\x04":
        return "zip"
    if head[:6] == b"7z\xbc\xaf\x27\x1c":
        return "7z"
    if len(head) > 262 and head[257:262] == b"ustar":
        return "tar"
    if head[:4] == b"GGUF":
        return "gguf"
    if head[:8] == b"\x89HDF\r\n\x1a\n":
        return "hdf5"
    if head[:6] == b"\x93NUMPY":
        return "npy"
    if head[:1] == b"\x80" and head[1:2] in (b"\x02", b"\x03", b"\x04", b"\x05"):
        return "pickle"
    if len(head) >= 9:
        n = struct.unpack("<Q", head[:8])[0]
        if 0 < n < 100_000_000 and head[8:9] == b"{":
            return "safetensors"
    if head[:1] in (b"(", b"c", b"]", b"}") and b"\n" in head[:200]:
        return "pickle-proto0?"
    return "unknown"

def pickle_walk(data: bytes) -> dict:
    """Walk the opcodes of one or more stacked pickles without executing them.

    Returns globals referenced (raw and after Python 2 name remapping), special opcodes,
    the number of call opcodes, and the parse error if the stream did not parse to the end.
    A loader executes opcodes one by one, so a payload before a corrupt tail still runs
    (ModelScan issue #338 §4): the error is reported, the partial result kept."""
    import io
    import pickletools
    out = {"globals": [], "special": [], "calls": 0, "error": None, "pickles": 0}
    pos = 0
    while pos < len(data) and out["pickles"] < MAX_STACKED_PICKLES:
        strings: list[str] = []
        memo_vals: list[str] = []
        ended = False
        try:
            for op_count, (op, arg, p) in enumerate(pickletools.genops(io.BytesIO(data[pos:]))):
                if op_count > 1_000_000 or len(out['globals']) > 50_000 or len(out['special']) > 50_000:
                    raise ValueError('pickle metadata limit')
                nm = op.name
                if isinstance(arg, str) and nm.endswith(("UNICODE", "STRING", "UNICODE8")):
                    strings.append(arg)
                if nm in ("BINPUT", "LONG_BINPUT", "MEMOIZE", "PUT") and strings:
                    memo_vals.append(strings[-1])
                if nm in ("GLOBAL", "INST"):
                    mod, _, name = str(arg).partition(" ")
                    out["globals"].append((mod, name))
                elif nm == "STACK_GLOBAL":
                    src = strings if len(strings) >= 2 else memo_vals
                    out["globals"].append((src[-2], src[-1]) if len(src) >= 2 else ("?", "?"))
                elif nm in ("EXT1", "EXT2", "EXT4"):
                    out["special"].append(nm)
                if nm in ("REDUCE", "NEWOBJ", "NEWOBJ_EX", "OBJ", "INST", "BUILD"):
                    out["calls"] += 1
                if nm == "STOP":
                    pos += p + 1
                    ended = True
                    break
        except Exception as e:  # noqa: BLE001 - any parse failure is evidence, not a crash
            out["error"] = e.__class__.__name__
            out["pickles"] += 1
            break
        out["pickles"] += 1
        if not ended or pos >= len(data) or data[pos:pos + 1] != b"\x80":
            break
    return out

def gguf_chat_templates(fh) -> list[tuple[str, str]]:
    """Read GGUF key/values from an open binary file; return (key, template) pairs.

    Header only: tensors are never read. Raises struct.error/ValueError on a
    truncated or malformed header (callers decide what that means).
    """
    if fh.read(4) != b"GGUF":
        raise ValueError("not a GGUF file")
    ver = struct.unpack("<I", fh.read(4))[0]
    if ver < 2:
        raise ValueError(f"GGUF v{ver} not supported")
    _n_tensors, n_kv = struct.unpack("<QQ", fh.read(16))

    def rstr():
        (ln,) = struct.unpack("<Q", fh.read(8))
        if ln > 50_000_000:
            raise ValueError("string too long")
        b = fh.read(ln)
        if len(b) != ln:
            raise struct.error("truncated string")
        return b.decode("utf-8", "replace")
    sizes = {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8}

    def skip(t):
        if t == 8:
            rstr()
        elif t == 9:
            it, cnt = struct.unpack("<IQ", fh.read(12))
            if it == 8:
                for _ in range(min(cnt, 10_000_000)):
                    rstr()
            else:
                n = sizes[it] * cnt
                if len(fh.read(n)) != n:
                    raise struct.error("truncated array")
        else:
            if len(fh.read(sizes[t])) != sizes[t]:
                raise struct.error("truncated value")
    out = []
    for _ in range(min(n_kv, 100_000)):
        key = rstr()
        (t,) = struct.unpack("<I", fh.read(4))
        if key.startswith("tokenizer.chat_template") and t == 8:
            out.append((key, rstr()))
        else:
            skip(t)
    return out

def gguf_data_end(fh) -> tuple[int, int, str | None]:
    """Return (n_tensors, end of tensor data, note) for an open GGUF file. Header and tensor table only; no tensor is read.

    end is aligned to general.alignment (default 32). note is set when a size can't be computed (unknown ggml type).
    """
    if fh.read(4) != b"GGUF":
        raise ValueError("not a GGUF file")
    ver = struct.unpack("<I", fh.read(4))[0]
    if ver < 2:
        raise ValueError(f"GGUF v{ver} not supported")
    n_t, n_kv = struct.unpack("<QQ", fh.read(16))
    if n_t > 1_000_000 or n_kv > 100_000:
        raise ValueError("impossible tensor or key count")
    sizes = {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8}

    def rstr():
        (ln,) = struct.unpack("<Q", fh.read(8))
        if ln > 50_000_000:
            raise ValueError("string too long")
        b = fh.read(ln)
        if len(b) != ln:
            raise struct.error("truncated string")
        return b
    align = 32
    for _ in range(n_kv):
        key = rstr()
        (t,) = struct.unpack("<I", fh.read(4))
        if t == 8:
            rstr()
        elif t == 9:
            it, cnt = struct.unpack("<IQ", fh.read(12))
            if it == 8:
                for _ in range(min(cnt, 10_000_000)):
                    rstr()
            else:
                n = sizes[it] * cnt
                if len(fh.read(n)) != n:
                    raise struct.error("truncated array")
        else:
            v = fh.read(sizes[t])
            if len(v) != sizes[t]:
                raise struct.error("truncated value")
            if key == b"general.alignment" and t in (4, 5):
                align = max(1, struct.unpack("<I", v)[0])
    end_rel, note = 0, None
    for _ in range(n_t):
        rstr()
        (nd,) = struct.unpack("<I", fh.read(4))
        if nd > 8:
            raise ValueError("impossible tensor rank")
        dims = struct.unpack(f"<{nd}Q", fh.read(8 * nd))
        typ, off = struct.unpack("<IQ", fh.read(12))
        if typ not in GGML_TYPE_SIZE:
            note = f"unknown ggml type {typ}"
            continue
        blk, per = GGML_TYPE_SIZE[typ]
        n = 1
        for d in dims:
            n *= d
        end_rel = max(end_rel, off + (n + blk - 1) // blk * per)
    pos = fh.tell()
    start = (pos + align - 1) // align * align
    return n_t, (start + end_rel + align - 1) // align * align if n_t else start, note
