from typing import Iterator

from volatility3.framework import interfaces
from volatility3.framework.layers import scanners

MARKER = b"<WLANProfile"
END = b"</WLANProfile>"
WINDOW = 0x1000


def scan(context: interfaces.context.ContextInterface, kernel_module_name: str) -> Iterator[str]:
    kernel = context.modules[kernel_module_name]
    layer = context.layers[context.layers[kernel.layer_name].config["memory_layer"]]
    for offset in layer.scan(context, scanners.BytesScanner(MARKER)):
        data = layer.read(offset, WINDOW, pad=True)
        end = data.find(END)
        yield data[: end + len(END) if end != -1 else WINDOW].decode("utf-8", "replace")
