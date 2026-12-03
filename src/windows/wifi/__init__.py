from collections import Counter
from typing import List, Optional, Tuple

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.layers import registry

# Must precede poolscanner: otherwise a circular import crashes Python <= 3.13.
from volatility3.framework.symbols import windows as _windows_symbols  # noqa: F401
from volatility3.plugins.windows import poolscanner
from volatility3.plugins.windows.registry import hivelist

from . import rows
from .correlate import correlate
from .layouts import connection, key
from .layouts.connection import ConnectionBlock
from .layouts.key import KeyBlock
from .pool import scan as pool_scan
from .profiles import parse as profile_parse
from .profiles import scan as profile_scan
from .profiles.parse import ProfileXml
from .registry import hive, network_list, wlansvc
from .registry.network_list import NetworkListProfile
from .registry.wlansvc import WlanSvcProfile


def _kernel_requirement() -> requirements.ModuleRequirement:
    return requirements.ModuleRequirement(
        name="kernel", description="Windows kernel", architectures=["Intel64"]
    )


def _poolscanner_requirement() -> requirements.VersionRequirement:
    return requirements.VersionRequirement(
        name="poolscanner", component=poolscanner.PoolScanner, version=(3, 0, 0)
    )


def _hivelist_requirement() -> requirements.VersionRequirement:
    return requirements.VersionRequirement(
        name="hivelist", component=hivelist.HiveList, version=(2, 0, 0)
    )


class Pool(interfaces.plugins.PluginInterface):
    """Lists the raw Wi-Fi key and connection blocks found in the nwifi.sys pool."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [_kernel_requirement(), _poolscanner_requirement()]

    @classmethod
    def list_blocks(
        cls, context: interfaces.context.ContextInterface, kernel_module_name: str
    ) -> Tuple[List[KeyBlock], List[ConnectionBlock]]:
        blocks = list(pool_scan.scan(context, kernel_module_name))
        keys = [k for b in blocks if (k := key.parse(b)) is not None]
        connections = [c for b in blocks if (c := connection.parse(b)) is not None]
        return keys, connections

    def _generator(self):
        keys, connections = self.list_blocks(self.context, self.config["kernel"])
        for block in connections:
            yield 0, rows.connection_row(block)
        for block in keys:
            yield 0, rows.key_row(block)

    def run(self) -> renderers.TreeGrid:
        return renderers.TreeGrid(rows.POOL_COLUMNS, self._generator())


class NetworkList(interfaces.plugins.PluginInterface):
    """Lists wireless profiles from the SOFTWARE NetworkList registry key."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [_kernel_requirement(), _hivelist_requirement()]

    @classmethod
    def list_profiles(cls, software: Optional[registry.RegistryHive]) -> List[NetworkListProfile]:
        if software is None:
            return []
        return network_list.parse(
            hive.read_tree(software, network_list.PROFILES),
            hive.read_tree(software, network_list.SIGNATURES),
        )

    def _generator(self):
        for profile in self.list_profiles(
            hive.software(self.context, self.config_path, self.config["kernel"])
        ):
            yield 0, rows.network_list_row(profile)

    def run(self) -> renderers.TreeGrid:
        return renderers.TreeGrid(rows.NETWORK_LIST_COLUMNS, self._generator())


class WlanSvc(interfaces.plugins.PluginInterface):
    """Lists WLAN profiles from the SOFTWARE WlanSvc registry key."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [_kernel_requirement(), _hivelist_requirement()]

    @classmethod
    def list_profiles(cls, software: Optional[registry.RegistryHive]) -> List[WlanSvcProfile]:
        if software is None:
            return []
        return wlansvc.parse(hive.read_tree(software, wlansvc.INTERFACES))

    def _generator(self):
        for profile in self.list_profiles(
            hive.software(self.context, self.config_path, self.config["kernel"])
        ):
            yield 0, rows.wlansvc_row(profile)

    def run(self) -> renderers.TreeGrid:
        return renderers.TreeGrid(rows.WLANSVC_COLUMNS, self._generator())


class Profiles(interfaces.plugins.PluginInterface):
    """Lists cached WLANProfile XML found in memory, one row per distinct profile."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [_kernel_requirement()]

    @classmethod
    def list_profiles(
        cls, context: interfaces.context.ContextInterface, kernel_module_name: str
    ) -> List[ProfileXml]:
        return [
            p
            for text in profile_scan.scan(context, kernel_module_name)
            if (p := profile_parse.parse(text)) is not None
        ]

    def _generator(self):
        copies = Counter(self.list_profiles(self.context, self.config["kernel"]))
        for profile, count in copies.items():
            yield 0, rows.profile_row(profile, count)

    def run(self) -> renderers.TreeGrid:
        return renderers.TreeGrid(rows.PROFILE_COLUMNS, self._generator())


class Keys(interfaces.plugins.PluginInterface):
    """Recovers Wi-Fi networks and keys from nwifi.sys pool, the registry and cached WLAN profiles."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            _kernel_requirement(),
            _poolscanner_requirement(),
            _hivelist_requirement(),
            requirements.VersionRequirement(name="pool", component=Pool, version=(1, 0, 0)),
            requirements.VersionRequirement(
                name="networklist", component=NetworkList, version=(1, 0, 0)
            ),
            requirements.VersionRequirement(name="wlansvc", component=WlanSvc, version=(1, 0, 0)),
            requirements.VersionRequirement(name="profiles", component=Profiles, version=(1, 0, 0)),
        ]

    def _generator(self):
        kernel = self.config["kernel"]
        keys, connections = Pool.list_blocks(self.context, kernel)
        # One lookup only: loading the hive twice fails with "Layer already exists".
        software = hive.software(self.context, self.config_path, kernel)
        networks = correlate(
            keys=keys,
            connections=connections,
            network_list=NetworkList.list_profiles(software),
            wlansvc=WlanSvc.list_profiles(software),
            profiles=Profiles.list_profiles(self.context, kernel),
        )
        for network in networks:
            yield 0, rows.row(network)

    def run(self) -> renderers.TreeGrid:
        return renderers.TreeGrid(rows.COLUMNS, self._generator())
