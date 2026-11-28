from dataclasses import dataclass, asdict
import time


class LimitError(ValueError):
    pass


@dataclass(frozen=True)
class Budget:
    max_memory_mib: int = 1024
    chunk_bytes: int = 32 * 1024 * 1024
    max_header_bytes: int = 4 * 1024 * 1024
    max_files: int = 4096
    max_depth: int = 16
    max_input_bytes: int = 1 << 40
    max_seconds: int = 3600
    max_tensors: int = 10000
    max_output_bytes: int = 16 * 1024 * 1024

    def __post_init__(self):
        caps = {
            "max_memory_mib": (16, 65536), "chunk_bytes": (8, 64 << 20),
            "max_header_bytes": (64, 16 << 20), "max_files": (1, 10000),
            "max_depth": (0, 32), "max_input_bytes": (1, 1 << 50),
            "max_seconds": (1, 86400), "max_tensors": (1, 20000),
            "max_output_bytes": (4096, 64 << 20),
        }
        for key, (low, high) in caps.items():
            value = getattr(self, key)
            if type(value) is not int or not low <= value <= high:
                raise ValueError(f"invalid budget: {key}")
        if self.chunk_bytes > self.max_memory_mib * (1 << 20) // 4:
            raise ValueError("chunk exceeds one quarter of working-memory target")
        if self.max_header_bytes > self.max_memory_mib * (1 << 20) // 4:
            raise ValueError("header exceeds one quarter of working-memory target")

    def as_dict(self):
        return asdict(self)


class Meter:
    def __init__(self, budget):
        self.budget = budget
        self.start = time.monotonic()
        self.bytes_read = 0
        self.tensors = 0

    def check(self):
        if time.monotonic() - self.start > self.budget.max_seconds:
            raise LimitError("wall-time budget exceeded")

    def read(self, stream, size):
        self.check()
        if size < 0 or self.bytes_read + size > self.budget.max_input_bytes:
            raise LimitError("input byte budget exceeded")
        data = stream.read(size)
        self.bytes_read += len(data)
        self.check()
        return data
