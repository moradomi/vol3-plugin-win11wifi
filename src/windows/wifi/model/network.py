from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional, Set


@dataclass
class Network:
    ssid: Optional[bytes]
    bssid: Optional[str] = None
    auth: Optional[str] = None
    cipher: Optional[str] = None
    passphrase: Optional[str] = None
    pmk: Optional[bytes] = None
    pmkid: Optional[bytes] = None
    verified: Optional[bool] = None
    created: Optional[datetime] = None
    last_connected: Optional[datetime] = None
    gateway_mac: Optional[str] = None
    creator: Optional[str] = None
    wlan_profile: Optional[str] = None
    network_list_profile: Optional[str] = None
    key_address: Optional[int] = None
    sources: Set[str] = field(default_factory=set)
