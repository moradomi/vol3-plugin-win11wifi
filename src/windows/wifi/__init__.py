"""Windows 11 Wi-Fi plugins.

There are 5 plugins in this file:

    windows.wifi.Keys         The "do everything" plugin. Runs all 4 plugins below and
                              combines their results into one row per Wi-Fi network.

    windows.wifi.Pool         Only the Wi-Fi driver's memory (nwifi.sys). This is where
                              the keys / passwords for the connected network show up.
    windows.wifi.NetworkList  Only the NetworkList registry key (when a network was
                              first and last connected to, and the router's MAC).
    windows.wifi.WlanSvc      Only the WlanSvc registry key (which user created the
                              Wi-Fi profile).
    windows.wifi.Profiles     Only the saved Wi-Fi profile XML files left in memory.

Use Keys normally. Use one of the smaller ones when you only care about one source,
or when you want to double check where something in the Keys output came from.
"""

from collections import Counter
from typing import List, Tuple

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements

# This line has to come BEFORE the poolscanner import below.
# If poolscanner gets imported first, Volatility 2.28.2 gets stuck in a loop of files
# importing each other and crashes (on Python 3.13 and older, 3.14 is fine).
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


# Every plugin needs to say what it requires before Volatility will run it.
# These 3 helpers just build those requirements so we don't copy/paste them 5 times.


def _kernel_requirement() -> requirements.ModuleRequirement:
    # Needs a 64-bit Windows memory dump.
    return requirements.ModuleRequirement(
        name="kernel", description="Windows kernel", architectures=["Intel64"]
    )


def _poolscanner_requirement() -> requirements.VersionRequirement:
    # Needs Volatility's pool scanner (used to search the Wi-Fi driver's memory).
    return requirements.VersionRequirement(
        name="poolscanner", component=poolscanner.PoolScanner, version=(3, 0, 0)
    )


def _hivelist_requirement() -> requirements.VersionRequirement:
    # Needs Volatility's hive list (used to find the SOFTWARE registry hive).
    return requirements.VersionRequirement(
        name="hivelist", component=hivelist.HiveList, version=(2, 0, 0)
    )


class Pool(interfaces.plugins.PluginInterface):
    """Lists the raw Wi-Fi key and connection blocks found in the nwifi.sys pool."""

    # Every result is shown, even duplicates, along with the memory address it was found at.

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [_kernel_requirement(), _poolscanner_requirement()]

    @classmethod
    def list_blocks(
        cls, context: interfaces.context.ContextInterface, kernel_module_name: str
    ) -> Tuple[List[KeyBlock], List[ConnectionBlock]]:
        """Searches the Wi-Fi driver's memory and returns two lists: (keys, connections).

        A "key" block holds the password / PMK. A "connection" block holds the SSID and BSSID.
        Keys also calls this, which is why it is a classmethod (can be called without
        running the plugin).
        """
        blocks = list(pool_scan.scan(context, kernel_module_name))
        keys = [k for b in blocks if (k := key.parse(b)) is not None]
        connections = [c for b in blocks if (c := connection.parse(b)) is not None]
        return keys, connections

    def _generator(self):
        # _generator makes the output rows. The 0 in each yield means "not indented".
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
    def list_profiles(
        cls,
        context: interfaces.context.ContextInterface,
        config_path: str,
        kernel_module_name: str,
    ) -> List[NetworkListProfile]:
        """Returns the Wi-Fi networks listed under NetworkList in the SOFTWARE hive."""
        software = hive.software(context, config_path, kernel_module_name)
        if software is None:  # the SOFTWARE hive wasn't in memory, so nothing to show
            return []
        return network_list.parse(
            hive.read_tree(software, network_list.PROFILES),
            hive.read_tree(software, network_list.SIGNATURES),
        )

    def _generator(self):
        for profile in self.list_profiles(self.context, self.config_path, self.config["kernel"]):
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
    def list_profiles(
        cls,
        context: interfaces.context.ContextInterface,
        config_path: str,
        kernel_module_name: str,
    ) -> List[WlanSvcProfile]:
        """Returns the Wi-Fi profiles listed under WlanSvc in the SOFTWARE hive."""
        software = hive.software(context, config_path, kernel_module_name)
        if software is None:  # the SOFTWARE hive wasn't in memory, so nothing to show
            return []
        return wlansvc.parse(hive.read_tree(software, wlansvc.INTERFACES))

    def _generator(self):
        for profile in self.list_profiles(self.context, self.config_path, self.config["kernel"]):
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
        """Searches all of memory for "<WLANProfile" XML and returns every copy it finds.

        Duplicates are kept here on purpose, Keys merges them and Profiles counts them.
        """
        return [
            p
            for text in profile_scan.scan(context, kernel_module_name)
            if (p := profile_parse.parse(text)) is not None
        ]

    def _generator(self):
        # The same profile usually shows up in memory many times. Instead of printing the
        # same row over and over, Counter groups identical ones and counts how many there are.
        copies = Counter(self.list_profiles(self.context, self.config["kernel"]))
        for profile, count in copies.items():
            yield 0, rows.profile_row(profile, count)

    def run(self) -> renderers.TreeGrid:
        return renderers.TreeGrid(rows.PROFILE_COLUMNS, self._generator())


class Keys(interfaces.plugins.PluginInterface):
    """Recovers Wi-Fi networks and keys from nwifi.sys pool, the registry and cached WLAN profiles.

    This is the main "do everything" plugin. It gets results from the 4 smaller plugins
    and merges them into one row per network, matching them up by SSID (network name).
    """

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            _kernel_requirement(),
            _poolscanner_requirement(),
            _hivelist_requirement(),
            # Keys uses the 4 smaller plugins, so it requires them too.
            requirements.VersionRequirement(name="pool", component=Pool, version=(1, 0, 0)),
            requirements.VersionRequirement(
                name="networklist", component=NetworkList, version=(1, 0, 0)
            ),
            requirements.VersionRequirement(name="wlansvc", component=WlanSvc, version=(1, 0, 0)),
            requirements.VersionRequirement(name="profiles", component=Profiles, version=(1, 0, 0)),
        ]

    def _generator(self):
        kernel = self.config["kernel"]

        # Step 1: get results from each source using the smaller plugins.
        keys, connections = Pool.list_blocks(self.context, kernel)
        # Step 2: correlate() matches everything up by SSID and fills in one Network per SSID.
        networks = correlate(
            keys=keys,
            connections=connections,
            network_list=NetworkList.list_profiles(self.context, self.config_path, kernel),
            wlansvc=WlanSvc.list_profiles(self.context, self.config_path, kernel),
            profiles=Profiles.list_profiles(self.context, kernel),
        )
        # Step 3: turn each Network into an output row.
        for network in networks:
            yield 0, rows.row(network)

    def run(self) -> renderers.TreeGrid:
        return renderers.TreeGrid(rows.COLUMNS, self._generator())
