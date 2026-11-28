WPA2_PSK = 7
WPA3_SAE = 9

AUTH_ALGORITHMS = {
    1: "Open",
    2: "Shared Key",
    3: "WPA",
    4: "WPA-PSK",
    5: "WPA-None",
    6: "WPA2",
    WPA2_PSK: "WPA2-PSK",
    8: "WPA3-Enterprise-192",
    WPA3_SAE: "WPA3-SAE",
    10: "OWE",
    11: "WPA3-Enterprise",
}

CIPHER_SUITES = {
    1: "WEP-40",
    2: "TKIP",
    4: "CCMP",
    5: "WEP-104",
    6: "BIP-CMAC",
    8: "GCMP",
    9: "GCMP-256",
    10: "CCMP-256",
}

PROFILE_AUTH = {
    "open": "Open",
    "shared": "Shared Key",
    "WPA": "WPA",
    "WPAPSK": "WPA-PSK",
    "WPA2": "WPA2",
    "WPA2PSK": "WPA2-PSK",
    "WPA3": "WPA3-Enterprise-192",
    "WPA3ENT192": "WPA3-Enterprise-192",
    "WPA3ENT": "WPA3-Enterprise",
    "WPA3SAE": "WPA3-SAE",
    "OWE": "OWE",
}


def auth_name(value: int) -> str:
    return AUTH_ALGORITHMS.get(value, f"Unknown ({value})")


def cipher_name(value: int) -> str:
    return CIPHER_SUITES.get(value, f"Unknown ({value})")


def profile_auth_name(value: str) -> str:
    return PROFILE_AUTH.get(value, value)
