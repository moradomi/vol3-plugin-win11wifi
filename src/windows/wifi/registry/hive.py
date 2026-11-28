from typing import Iterable, Iterator, Optional, Tuple, TypeVar

from volatility3.framework import exceptions, interfaces
from volatility3.framework.layers import registry
from volatility3.framework.renderers import conversion
from volatility3.plugins.windows.registry import hivelist

from .tree import RegKey, Value

SOFTWARE = "\\SOFTWARE"
ERRORS = (exceptions.InvalidAddressException, registry.RegistryFormatException, ValueError, TypeError)

T = TypeVar("T")


def software(
    context: interfaces.context.ContextInterface, config_path: str, kernel_module_name: str
) -> Optional[registry.RegistryHive]:
    hives = hivelist.HiveList.list_hives(
        context, config_path, kernel_module_name, filter_string=SOFTWARE
    )
    return next((h for h in hives if h.get_name().upper().endswith(SOFTWARE)), None)


def read_tree(hive: registry.RegistryHive, path: str) -> Optional[RegKey]:
    try:
        node = hive.get_key(path)
    except (KeyError, *ERRORS):
        return None
    return _snapshot(node)


def _snapshot(node: interfaces.objects.ObjectInterface) -> RegKey:
    return RegKey(
        name=str(node.get_name()),
        last_write=_attempt(lambda: conversion.wintime_to_datetime(node.LastWriteTime.QuadPart)),
        values=dict(_values(node)),
        subkeys=tuple(_snapshot(k) for k in _safe(node.get_subkeys)),
    )


def _values(node: interfaces.objects.ObjectInterface) -> Iterator[Tuple[str, Value]]:
    for value in _safe(node.get_values):
        data = _attempt(value.decode_data)
        if data is not None:
            yield str(value.get_name()), data


def _safe(produce) -> Iterator:
    try:
        yield from produce()
    except ERRORS:
        return


def _attempt(read) -> Optional[T]:
    try:
        return read()
    except ERRORS:
        return None
