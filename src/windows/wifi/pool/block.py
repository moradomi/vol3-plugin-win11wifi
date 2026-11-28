from dataclasses import dataclass

TAG = b"wgmu"
BLOCK_SIZE = 0x110
HEADER_SIZE = 0x10
SUBTAG = slice(0x08, 0x0C)


@dataclass(frozen=True)
class PoolBlock:
    address: int
    body: bytes

    @property
    def subtag(self) -> bytes:
        return self.body[SUBTAG]
