"""Descriptor-relative Linux intake; no model code is imported."""
import hashlib
import json
import math
import os
import stat
import struct
from contextlib import contextmanager
from pathlib import Path

from .config import LimitError


class UnsafeArtifact(ValueError):
    pass


class UnsupportedArtifact(ValueError):
    pass


def identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def supported_platform():
    return (os.name == "posix" and hasattr(os, "O_NOFOLLOW")
            and hasattr(os, "O_DIRECTORY") and os.path.isdir("/proc/self/fd")
            and os.open in os.supports_dir_fd and os.scandir in os.supports_fd)


def valid_name(name):
    return (isinstance(name, str) and 0 < len(name) <= 512
            and not any(ord(c) < 32 or ord(c) == 127 or
                        0xD800 <= ord(c) <= 0xDFFF for c in name))


def safe_parts(path):
    if not valid_name(path) or "\\" in path or ":" in path:
        raise UnsafeArtifact("invalid relative path")
    parts = path.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise UnsafeArtifact("invalid relative path")
    return parts


@contextmanager
def directory_at(parent, parts):
    fd = os.dup(parent)
    try:
        for part in parts:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                            dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


@contextmanager
def intake(path):
    if not supported_platform():
        raise UnsupportedArtifact("descriptor-safe intake requires Linux /proc")
    absolute = Path(os.path.abspath(path))
    base = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        with directory_at(base, absolute.parts[1:-1]) as parent:
            if absolute == Path("/"):
                raise UnsafeArtifact("filesystem root is not a supported input")
            name = absolute.name
            info = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if stat.S_ISDIR(info.st_mode):
                with directory_at(parent, [name]) as root:
                    if identity(os.fstat(root)) != identity(info):
                        raise UnsafeArtifact("input root changed")
                    yield root, None
            elif stat.S_ISREG(info.st_mode):
                yield parent, name
            else:
                raise UnsafeArtifact("input is a symlink or non-regular file")
    finally:
        os.close(base)


def inventory(root, single, meter):
    entries = {}
    rejected = []
    seen = 0

    def visit(fd, prefix, depth):
        nonlocal seen
        if depth > meter.budget.max_depth:
            raise LimitError("directory depth exceeded")
        with os.scandir(fd) as iterator:
            for entry in iterator:
                meter.check()
                seen += 1
                if seen > meter.budget.max_files:
                    raise LimitError("file/entry limit exceeded")
                rel = prefix + entry.name
                try:
                    safe_parts(rel)
                    info = entry.stat(follow_symlinks=False)
                    if stat.S_ISDIR(info.st_mode):
                        with directory_at(fd, [entry.name]) as child:
                            if identity(os.fstat(child)) != identity(info):
                                raise UnsafeArtifact("directory changed")
                            visit(child, rel + "/", depth + 1)
                    elif stat.S_ISREG(info.st_mode):
                        entries[rel] = identity(info)
                    else:
                        rejected.append((rel, "symlink or special file"))
                except LimitError:
                    raise
                except (OSError, UnsafeArtifact):
                    rejected.append((rel[:512], "unsafe path or changed entry"))

    if single is not None:
        safe_parts(single)
        entries[single] = identity(os.stat(single, dir_fd=root, follow_symlinks=False))
    else:
        visit(root, "", 0)
    return dict(sorted(entries.items())), sorted(rejected)


@contextmanager
def open_artifact(root, path, expected):
    parts = safe_parts(path)
    with directory_at(root, parts[:-1]) as parent:
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                     dir_fd=parent)
        with os.fdopen(fd, "rb", buffering=0) as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode) or identity(before) != expected:
                raise UnsafeArtifact("artifact identity changed")
            try:
                yield stream
            finally:
                after = os.fstat(stream.fileno())
                current = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
                if identity(after) != expected or identity(current) != expected:
                    raise UnsafeArtifact("artifact changed during read")


def hash_stream(stream, meter, size):
    digest = hashlib.sha256()
    remaining = size
    while remaining:
        data = meter.read(stream, min(remaining, meter.budget.chunk_bytes))
        if not data:
            raise UnsafeArtifact("unexpected end of file")
        digest.update(data)
        remaining -= len(data)
    return digest.hexdigest()


def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise UnsafeArtifact("duplicate JSON key")
            result[key] = value
        return result

    def constant(_):
        raise UnsafeArtifact("nonfinite JSON constant")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                          parse_constant=constant)
    except (ValueError, RecursionError, UnicodeError) as exc:
        raise UnsafeArtifact("invalid or duplicate-key JSON") from exc


DTYPES = {"BOOL": 1, "U8": 1, "I8": 1, "I16": 2, "U16": 2,
          "F16": 2, "BF16": 2, "I32": 4, "U32": 4, "F32": 4,
          "I64": 8, "U64": 8, "F64": 8, "F8_E4M3": 1, "F8_E5M2": 1}
FLOAT_FORMATS = {"F16": "e", "F32": "f", "F64": "d", "BF16": "H"}


def read_header(stream, meter, size):
    stream.seek(0)
    prefix = meter.read(stream, 8)
    if len(prefix) != 8:
        raise UnsafeArtifact("truncated header prefix")
    length = int.from_bytes(prefix, "little")
    if length > meter.budget.max_header_bytes:
        raise LimitError("header size limit exceeded")
    if not 2 <= length <= size - 8:
        raise UnsafeArtifact("invalid header length")
    raw = meter.read(stream, length)
    if len(raw) != length or not raw.startswith(b"{"):
        raise UnsafeArtifact("invalid header")
    header = strict_json(raw)
    if not isinstance(header, dict):
        raise UnsafeArtifact("header must be an object")
    metadata = header.pop("__metadata__", {})
    if not isinstance(metadata, dict) or any(not isinstance(v, str) for v in metadata.values()):
        raise UnsafeArtifact("invalid SafeTensors metadata")
    if meter.tensors + len(header) > meter.budget.max_tensors:
        raise LimitError("tensor count limit exceeded")
    meter.tensors += len(header)
    tensors = {}
    for name, spec in header.items():
        meter.check()
        if not valid_name(name) or not isinstance(spec, dict):
            raise UnsafeArtifact("invalid tensor entry")
        if set(spec) != {"dtype", "shape", "data_offsets"}:
            raise UnsafeArtifact("unexpected tensor fields")
        dtype, shape, offsets = spec["dtype"], spec["shape"], spec["data_offsets"]
        if not isinstance(dtype, str) or dtype not in DTYPES:
            raise UnsupportedArtifact("unsupported tensor dtype")
        if (not isinstance(shape, list) or len(shape) > 32 or
                any(type(n) is not int or not 0 <= n <= (1 << 63) - 1 for n in shape)):
            raise UnsafeArtifact("invalid shape")
        count = 1
        for n in shape:
            count *= n
            if count > (1 << 63) - 1:
                raise UnsafeArtifact("shape overflow")
        if (not isinstance(offsets, list) or len(offsets) != 2 or
                any(type(n) is not int for n in offsets)):
            raise UnsafeArtifact("invalid offsets")
        begin, end = offsets
        if not 0 <= begin <= end <= size - 8 - length:
            raise UnsafeArtifact("offset outside data region")
        if end - begin != count * DTYPES[dtype]:
            raise UnsafeArtifact("shape/byte count mismatch")
        tensors[name] = {"name": name, "dtype": dtype, "shape": shape,
                         "count": count, "offsets": offsets}
    cursor = 0
    for begin, end in sorted(t["offsets"] for t in tensors.values()):
        if begin != cursor:
            raise UnsafeArtifact("overlap or gap in tensor data")
        cursor = end
    if cursor != size - 8 - length:
        raise UnsafeArtifact("unindexed tensor data")
    # Delegate to the official parser using the SAME open descriptor, not a
    # candidate-controlled path. The library maps the file but reads no tensors.
    try:
        from safetensors import safe_open
    except ImportError as exc:
        raise UnsupportedArtifact("official SafeTensors parser unavailable") from exc
    try:
        with safe_open(f"/proc/self/fd/{stream.fileno()}", framework="np") as handle:
            if set(handle.keys()) != set(tensors):
                raise UnsafeArtifact("official parser key disagreement")
            for name, tensor in tensors.items():
                if list(handle.get_slice(name).get_shape()) != tensor["shape"]:
                    raise UnsafeArtifact("official parser shape disagreement")
    except (ValueError, OSError, RuntimeError) as exc:
        raise UnsafeArtifact("official SafeTensors validation failed") from exc
    except Exception as exc:
        raise UnsafeArtifact("official SafeTensors validation failed") from exc
    return 8 + length, tensors


def numeric_stats(stream, meter, base, tensor):
    dtype = tensor["dtype"]
    if dtype not in FLOAT_FORMATS:
        return None
    width = DTYPES[dtype]
    step = max(width, meter.budget.chunk_bytes // width * width)
    begin, end = tensor["offsets"]
    stream.seek(base + begin)
    remaining = end - begin
    finite = bad = 0
    mean = m2 = 0.0
    low = high = None
    while remaining:
        raw = meter.read(stream, min(step, remaining))
        if len(raw) != min(step, remaining):
            raise UnsafeArtifact("truncated tensor data")
        remaining -= len(raw)
        for (value,) in struct.iter_unpack("<" + FLOAT_FORMATS[dtype], raw):
            if dtype == "BF16":
                value = struct.unpack("<f", struct.pack("<I", value << 16))[0]
            if not math.isfinite(value):
                bad += 1
                continue
            finite += 1
            low = value if low is None else min(low, value)
            high = value if high is None else max(high, value)
            delta = value - mean
            mean += delta / finite
            m2 += delta * (value - mean)
        meter.check()
    variance = m2 / finite if finite else None
    return {"finite_count": finite, "nonfinite_count": bad,
            "min": low, "max": high,
            "mean": mean if finite and math.isfinite(mean) else None,
            "variance": max(0.0, variance) if variance is not None and
                        math.isfinite(variance) else None,
            "variance_kind": "population",
            "diagnostic": "empty_or_no_finite_values" if not finite else
                          ("numeric_overflow" if not math.isfinite(mean) or
                           not math.isfinite(m2) else None)}


def read_index(stream, meter, size):
    if size > meter.budget.max_header_bytes:
        raise LimitError("index exceeds metadata limit")
    stream.seek(0)
    raw = meter.read(stream, size)
    if len(raw) != size:
        raise UnsafeArtifact("truncated index")
    obj = strict_json(raw)
    if not isinstance(obj, dict) or not isinstance(obj.get("weight_map"), dict):
        raise UnsafeArtifact("missing index weight_map")
    mapping = obj["weight_map"]
    if not mapping or len(mapping) > meter.budget.max_tensors:
        raise LimitError("empty or oversized shard mapping")
    for key, path in mapping.items():
        if not valid_name(key) or not isinstance(path, str):
            raise UnsafeArtifact("invalid shard mapping")
        safe_parts(path)
        if not path.lower().endswith(".safetensors"):
            raise UnsafeArtifact("index points to unsupported shard")
    return mapping
