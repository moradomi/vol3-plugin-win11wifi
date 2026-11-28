from pathlib import Path

from volatility3.framework import constants

constants.PLUGINS_PATH.append(str(Path(__file__).resolve().parents[1] / "src"))
