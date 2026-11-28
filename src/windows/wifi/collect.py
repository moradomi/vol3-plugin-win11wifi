from typing import List

from volatility3.framework import interfaces

from .correlate import correlate
from .layouts import connection, key
from .model.network import Network
from .pool import scan as pool_scan
from .profiles import parse as profile_parse
from .profiles import scan as profile_scan
from .registry import hive, network_list, wlansvc


def networks(
    context: interfaces.context.ContextInterface, config_path: str, kernel_module_name: str
) -> List[Network]:
    blocks = list(pool_scan.scan(context, kernel_module_name))
    software = hive.software(context, config_path, kernel_module_name)

    def tree(path: str):
        return hive.read_tree(software, path) if software is not None else None

    return correlate(
        keys=[k for b in blocks if (k := key.parse(b)) is not None],
        connections=[c for b in blocks if (c := connection.parse(b)) is not None],
        network_list=network_list.parse(
            tree(network_list.PROFILES), tree(network_list.SIGNATURES)
        ),
        wlansvc=wlansvc.parse(tree(wlansvc.INTERFACES)),
        profiles=[
            p
            for text in profile_scan.scan(context, kernel_module_name)
            if (p := profile_parse.parse(text)) is not None
        ],
    )
