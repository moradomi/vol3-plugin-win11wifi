def wlan_profile(name: str, ssid_hex: str, auth: str = "WPA2PSK", encryption: str = "AES") -> str:
    return f"""<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
	<name>{name}</name>
	<SSIDConfig>
		<SSID>
			<hex>{ssid_hex}</hex>
			<name>{name}</name>
		</SSID>
	</SSIDConfig>
	<MSM>
		<security>
			<authEncryption>
				<authentication>{auth}</authentication>
				<encryption>{encryption}</encryption>
				<useOneX>false</useOneX>
			</authEncryption>
			<sharedKey>
				<keyType>passPhrase</keyType>
				<protected>true</protected>
				<keyMaterial>01000000D08C9DDF0115D1118C7A00C04FC297EB</keyMaterial>
			</sharedKey>
		</security>
	</MSM>
</WLANProfile>"""
