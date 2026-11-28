from typing import Iterator

from volatility3.framework import interfaces
from volatility3.plugins.windows import poolscanner

from .block import BLOCK_SIZE, HEADER_SIZE, TAG, PoolBlock

ALIGNMENT = 0x10


def scan(
    context: interfaces.context.ContextInterface, kernel_module_name: str
) -> Iterator[PoolBlock]:
    kernel = context.modules[kernel_module_name]
    layer = context.layers[kernel.layer_name]
    constraint = poolscanner.PoolConstraint(
        TAG, type_name="_POOL_HEADER", size=(BLOCK_SIZE, BLOCK_SIZE)
    )
    for _, header in poolscanner.PoolScanner.pool_scan(
        context,
        kernel_module_name,
        kernel.layer_name,
        kernel.symbol_table_name,
        [constraint],
        alignment=ALIGNMENT,
    ):
        address = header.vol.offset + HEADER_SIZE
        yield PoolBlock(address, layer.read(address, BLOCK_SIZE - HEADER_SIZE, pad=True))
