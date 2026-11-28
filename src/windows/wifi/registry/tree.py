from dataclasses import dataclass, field
from datetime import datetime
from typing import Mapping, Optional, Tuple, Union

Value = Union[bytes, int]


@dataclass(frozen=True)
class RegKey:
    name: str
    last_write: Optional[datetime] = None
    values: Mapping[str, Value] = field(default_factory=dict)
    subkeys: Tuple["RegKey", ...] = ()

    def subkey(self, name: str) -> Optional["RegKey"]:
        wanted = name.casefold()
        return next((k for k in self.subkeys if k.name.casefold() == wanted), None)

    def value(self, name: str) -> Optional[Value]:
        wanted = name.casefold()
        return next((v for n, v in self.values.items() if n.casefold() == wanted), None)
