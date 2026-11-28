from typing import List

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.plugins.windows import poolscanner
from volatility3.plugins.windows.registry import hivelist

from . import collect, rows


class Keys(interfaces.plugins.PluginInterface):
    """Recovers Wi-Fi networks and keys from nwifi.sys pool, the registry and cached WLAN profiles."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(
                name="kernel", description="Windows kernel", architectures=["Intel64"]
            ),
            requirements.VersionRequirement(
                name="poolscanner", component=poolscanner.PoolScanner, version=(3, 0, 0)
            ),
            requirements.VersionRequirement(
                name="hivelist", component=hivelist.HiveList, version=(2, 0, 0)
            ),
        ]

    def _generator(self):
        for network in collect.networks(self.context, self.config_path, self.config["kernel"]):
            yield 0, rows.row(network)

    def run(self) -> renderers.TreeGrid:
        return renderers.TreeGrid(rows.COLUMNS, self._generator())
