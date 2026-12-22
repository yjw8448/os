"""Pinned linux-firmware files, symlinks and license notices for tag 20261019."""

LINUX_FIRMWARE_TAG = "20261019"

# Pinned firmware files installed under /usr/lib/firmware/<path>.
FIRMWARE_SHA256 = {
    # Broadcom BCM43438/AP6212 SDIO Wi-Fi (XiFan XF35H).
    "brcm/brcmfmac43430-sdio.bin": "0717f8e798f3962230e76e9d840385ba127a38d31d6a55acd5c97cf53e4acc9d",
    "brcm/brcmfmac43430-sdio.clm_blob": "3376b9c9b32d16bf762e21c7fafb665365070ae240d092498d0d1987c22022aa",
    "brcm/brcmfmac43430-sdio.txt": "fdef0603345dd023ad28c0eff2d5167915c617bee2d6944da9a6da1c4ac87ca5",
    "brcm/brcmfmac43430a0-sdio.bin": "ad85074b7919517d7e1a7e463e0176d46e7b312216bd7aa372e4aee2bfe8e07a",
    "brcm/brcmfmac43430a0-sdio.txt": "fdef0603345dd023ad28c0eff2d5167915c617bee2d6944da9a6da1c4ac87ca5",
    # Atheros ath9k_htc USB (AR9271, AR7010).
    "ath9k_htc/htc_7010-1.4.0.fw": "737850aaf66ca13f82e0f5ca5e758f606f840c2f23c291350ab916bbf88e6f75",
    "ath9k_htc/htc_9271-1.4.0.fw": "78f7d592a95b419a02fde7440f30c606fc31a871cf0ce150ced40d4857173eb0",
    # MediaTek MT7601U, MT7610U, MT7612U and MT7921U/MT7920 Wi-Fi + Bluetooth.
    "mediatek/BT_RAM_CODE_MT7961_1_2_hdr.bin": "7a440a0f7404c73a2f03d8cc0475ac9f7fdc931b494dce37705e7d578153dbae",
    "mediatek/BT_RAM_CODE_MT7961_1a_2_hdr.bin": "671d18fd594a73bc4747c1922b17271878c8bb26fa8fd122238e797d52e337e9",
    "mediatek/WIFI_MT7961_patch_mcu_1_2_hdr.bin": "a276c06c2b772adb50b86639d33c82824ff4c21d617feb78caea74c040b873f6",
    "mediatek/WIFI_MT7961_patch_mcu_1a_2_hdr.bin": "a766c4e39815e554c80ce5b1596095ff283a60db93356679fecd6494f71cee23",
    "mediatek/WIFI_RAM_CODE_MT7961_1.bin": "b94217a951518a9c14095765f367bc5dd7698f2dc033941d6f18fc2ebd6a2ab9",
    "mediatek/WIFI_RAM_CODE_MT7961_1a.bin": "3edec74ffe341b917e7fa4ddb2b68851411f2416555f10619a5900fa4b141e6c",
    "mediatek/mt7601u.bin": "4511b1d840e22aea2bf5fdca419c91c0d94cbfb291b9ac4f8be6d9100d1a7046",
    "mediatek/mt7610u.bin": "5a4268e9021bb587426ba624b425f1e660bfc82cd63b36ad3ce6fb9ce6751760",
    "mediatek/mt7662.bin": "f7e52492f58088cae50e51a54cca68e4abc5b74f7d0b6b731dbb4c04465a94b6",
    "mediatek/mt7662_rom_patch.bin": "6f0e871268f6e4d99196d90d89bcc09fe493d010366260a2cfcaa5dd66095f8c",
    # Ralink rt2800usb (RT2870/RT3070/RT5370/RT5572) and rt73usb.
    "rt2870.bin": "251b8918391eac6415d60dca239e415aad0177e885376f2a17782e64fcbbe317",
    "rt73.bin": "a57745fa55b7700ff410bc69f3630c889e46d771ac17f6c48bda1c02908116bc",
    # Realtek USB Bluetooth controllers and Wi-Fi/BT combo chips.
    "rtl_bt/rtl8723a_fw.bin": "756951ee36e417c0714b00547a6175d5d5decbe1e4cf7585f211019150c7cd10",
    "rtl_bt/rtl8723b_fw.bin": "c9c8a9f6ebd90b7449a7e4d38ee39952dc7cc47d6c1d054e42cfbb5e4d818853",
    "rtl_bt/rtl8723bs_config.bin": "a6319ce368257b45820fcf11f8821b6eea7ddcc649f59a282498bf7a33210103",
    "rtl_bt/rtl8723d_fw.bin": "6b70723b2db9b658cd9535fe36f1494b4494699e1ad07920c9356f8bd90d9263",
    "rtl_bt/rtl8761b_config.bin": "6ddeb15f23588053e00cb08d25588bd7cf98d60fa93d9478efcef4ae8064a7ac",
    "rtl_bt/rtl8761b_fw.bin": "4c50dac2714bad1a75944d1b770304fa3fbf84cd898942489c7eb2ef497ad53b",
    "rtl_bt/rtl8761bu_config.bin": "6c28a3f07c6a30ed208c4b64862a23f02b7d93543ea980edd24df16bab45095f",
    "rtl_bt/rtl8761bu_fw.bin": "1d7a9597349ad89344fa16c1913d3e39e9a12e966e417ca16871bc79bbe59edb",
    "rtl_bt/rtl8821a_fw.bin": "3ed5077f8f02ff2b06be257691dc72061efac976cd2dc174057833624c820b9d",
    "rtl_bt/rtl8821c_config.bin": "292717b0610ce920f66b734c299d349ea59a4c4400044078d8fc65625f17e382",
    "rtl_bt/rtl8821c_fw.bin": "dfe7ef772d078ec09490c02190a32fcd40b3eaf3b040049d8930eb80e6d5743c",
    "rtl_bt/rtl8821cs_fw.bin": "3baa2eeaa43c959054687a67771e7435e73b2ff3e79dfb765121d8b7dc719391",
    "rtl_bt/rtl8822b_config.bin": "ea082136d5285655372e3805cd50d961bd7d42085c6fc1058a115a7e844df9c1",
    "rtl_bt/rtl8822b_fw.bin": "eecef2c3b2ff03c3a41292a93a25eca6f4ec38eb4a7491a3651b530be89a04fc",
    "rtl_bt/rtl8822cu_fw.bin": "bb8b1221b62749baebfa3e60271d6d90b1db5e3a480e3255be82c9fb58fe9577",
    "rtl_bt/rtl8851bu_fw.bin": "7fcf88c00b2548a5ff157102a35722db5e4be655dab1ce8d9bddb6df85f88f24",
    "rtl_bt/rtl8852au_fw.bin": "fb52f72e986d4c96dbf7263650d3766abcbcf10c0a4f23a065ba2c388b19c125",
    "rtl_bt/rtl8852bu_fw.bin": "c2b0d34a4ff8a8ea136993f0dc4ba657522d84231b4094c2a53cda39afc91c57",
    "rtl_bt/rtl8852cu_fw.bin": "9b8b27741a914c1cecc1ab9837194236890522101a57ba1898eb55f8d538dae0",
    "rtl_bt/rtl8852cu_fw_v2.bin": "d1314df53b8f4282f9db57a727ba77c180bc6fd05bf2c306e960326a4ef48660",
    # Realtek r8152 USB Gigabit/2.5G Ethernet adapters (RTL8153/RTL8156).
    "rtl_nic/rtl8153a-2.fw": "7d4f422ec0e8141576c1b486fe6b7c6ce8ec9ea1f650815fd4058878c038366d",
    "rtl_nic/rtl8153a-3.fw": "c7099a1b0fc80e02ff7276aacbb08b5771e2f5c763fb76a7a8df3a89d58d8208",
    "rtl_nic/rtl8153a-4.fw": "99a05414fc0ae3b99a453d73b5cae90bfa6d371320f78011fc58cb03a33e2a09",
    "rtl_nic/rtl8153b-2.fw": "137c9c752e8648ecfcf3b74ffc7d675c098145c222e2969721e6257af31716bc",
    "rtl_nic/rtl8153c-1.fw": "bbe5f74bd2625b71c9a70e0588472ef670b5eeb65f83b1202cd25b3381720a3f",
    "rtl_nic/rtl8156a-2.fw": "7b50f4a307bde7b3f384935537c4d9705457fa42613eb0003ffbc4e19461a1e0",
    "rtl_nic/rtl8156b-2.fw": "5a3b21e27305876af8eac4b9bd11a821487b338e4ac1b58b8be8d23467d3f91f",
    # Realtek rtl8xxxu USB Wi-Fi (including on-board RTL8188EU/FU and RTL8723AU/BU)
    # and staging r8723bs (symlinked to rtl8723bu_nic.bin).
    "rtlwifi/rtl8188eufw.bin": "2ff74315287529dec2e50eb57d6e0c97d2116f28ae166773ccdf93b6360000c4",
    "rtlwifi/rtl8188fufw.bin": "e6189d6d7032b83f0ed4284629c43db66262449a866f33fd329e611239f62e1f",
    "rtlwifi/rtl8192cufw_A.bin": "32846065b017c8b1d2d448e8c0ea2f5e741424809be49f2c6a6261339cd0b0cf",
    "rtlwifi/rtl8192cufw_B.bin": "479e5e6732b0e07cfcab4cc190b8c30465c0b7f8c0ed22d742bedd4412cbcf2a",
    "rtlwifi/rtl8192cufw_TMSC.bin": "c083f2db36ef33d0ffffc979aba1d40f55fa9dc38dce50f26e0108a21c080286",
    "rtlwifi/rtl8192eu_nic.bin": "b15bc955fba2fc3abc093affe62c9f7284a0b84d4f13f8ce55366488dc9aad8b",
    "rtlwifi/rtl8192fufw.bin": "3001f8b50176ede76d0cde20c7c7ff84ebe12331049e65e1a1a768b1d45b74de",
    "rtlwifi/rtl8710bufw_SMIC.bin": "5601323d5840f81aae228545ef6a7285afefcc0979c286a296e3ec731d67177d",
    "rtlwifi/rtl8710bufw_UMC.bin": "ca3701b33c715136d818fd7fc95ef851c30f2fd9d5e265781094c7234fc7da01",
    "rtlwifi/rtl8723aufw_A.bin": "d63e39f41dd726b3a833e64fea44696c7b74ad595d31dcaae509b17d247f125c",
    "rtlwifi/rtl8723aufw_B.bin": "850374b96076ab4b854ee9dc42ef57f9bd6b24493b74ba6b609c690d17f1c552",
    "rtlwifi/rtl8723aufw_B_NoBT.bin": "a24af5491dbfa3937633049fc66576ed478dec60e7676263f00a2ce9dd22c25b",
    "rtlwifi/rtl8723bu_nic.bin": "a52b5a7be4841b4b2839eddf5122b3300a3610866abe4bb3c3c9e444c8ab7969",
    # Realtek rtw88 USB and SDIO Wi-Fi (8723DU/DS/CS, 8821AU/CU/CS, 8822BU/BS/CU/CS, 8812AU/8814AU).
    "rtw88/rtw8703b_fw.bin": "5e32bd891c74a0719c871726b74490cf5e1a05cdcefb8fe2414f80fffdeb9f9d",
    "rtw88/rtw8703b_wow_fw.bin": "7156b0d2b4580e63d11a3a78258c35ff28e840c7c6428953920ae6a1cd5d05ac",
    "rtw88/rtw8723d_fw.bin": "9c64e079815a333a3f7b731be7cc0be65206ebc883891659dc8ff5ed36a5e2f5",
    "rtw88/rtw8812a_fw.bin": "abdcca4e8bf76ebfba23d433de310ffefebd0ff9d01990639d4cd9602b32b71a",
    "rtw88/rtw8814a_fw.bin": "aa6bf9d62b2d2d8a37254fd6d917ba2839888cdedc21850d4481874cb1d3d7cb",
    "rtw88/rtw8821a_fw.bin": "4693ece655044d96f81bd3f3e8db14dc352b493219c4fd0a75788a6fbd9eac3c",
    "rtw88/rtw8821c_fw.bin": "2ef409bc418549fcf294061dd0cae1fc22fd9da79b60524950b25de18732f3f0",
    "rtw88/rtw8822b_fw.bin": "a72da690597bfa99d8eb6fc2ab090d18d8ad92ac2befd35db1c9e3662d8d8418",
    "rtw88/rtw8822c_fw.bin": "3deecb31210986d98cdbfb000391e08d602a6eee4ffc883969faa2b907ab03ba",
    "rtw88/rtw8822c_wow_fw.bin": "6717fc6ff426a74571ac4f04cd9698fb2f356012c05c58aa64cf21ceb6b958a2",
    # Realtek rtw89 Wi-Fi 6/6E USB (8851BU, 8852AU/BU/CU).
    "rtw89/rtw8851b_fw-1.bin": "1c4ccb5fa06bf5649146025e95993db66876a1fbc0bd766ec05686587f69c1b7",
    "rtw89/rtw8852a_fw-1.bin": "fdb5513cf7372440d7980a61aa4b753b192b056734a978458ae4a4ef7f4b2c1e",
    "rtw89/rtw8852b_fw-2.bin": "6ff6aeb56bb5b85cba333b755f8cc1dbfe9ff6e5b16e39f6ba01ce7f1eaa7714",
    "rtw89/rtw8852c_fw-2.bin": "916e87d1470bce5400712f53d419ae68a0f44d858670c57e118d4f0b1d89c5b4",
}

# License notices from linux-firmware/LICENSES/ covering the files above.
LICENSE_SHA256 = {
    "LICENCE.mediatek": "a90d3f66704d85889945fec5525ea77622549da83aced1aac99828383f8f1805",
    "LICENCE.open-ath9k-htc-firmware": "83870e84c54aa76be973a78387b342c80ef0908b8cb82edde6d54c511b18c16c",
    "LICENCE.ralink-firmware.txt": "d7bec70668ddd4aae8fb4aa32870e54b49fcdb0b9b007aa9f54b53a1ac7461bd",
    "LICENCE.ralink_a_mediatek_company_firmware": "8568352b57f3574f9d5b2753cdb7c6e5eb2b79e82fbb9c9ba6566947467ef508",
    "LICENCE.rtlwifi_firmware.txt": "a61351665b4f264f6c631364f85b907d8f8f41f8b369533ef4021765f9f3b62e",
}

# Symlinks specified in linux-firmware WHENCE for the drivers above.
FIRMWARE_SYMLINKS = {
    "usr/lib/firmware/mt7601u.bin": "mediatek/mt7601u.bin",
    "usr/lib/firmware/mt7662.bin": "mediatek/mt7662.bin",
    "usr/lib/firmware/mt7662_rom_patch.bin": "mediatek/mt7662_rom_patch.bin",
    "usr/lib/firmware/rtl_bt/rtl8723b_config.bin": "rtl8723bs_config.bin",
    "usr/lib/firmware/rtl_bt/rtl8723d_config.bin": "rtl8821c_config.bin",
    "usr/lib/firmware/rtl_bt/rtl8821a_config.bin": "rtl8821c_config.bin",
    "usr/lib/firmware/rtl_bt/rtl8821cs_config.bin": "rtl8761b_config.bin",
    "usr/lib/firmware/rtl_bt/rtl8822cu_config.bin": "rtl8761bu_config.bin",
    "usr/lib/firmware/rtl_bt/rtl8851bu_config.bin": "rtl8761bu_config.bin",
    "usr/lib/firmware/rtl_bt/rtl8852au_config.bin": "rtl8761bu_config.bin",
    "usr/lib/firmware/rtl_bt/rtl8852bu_config.bin": "rtl8761bu_config.bin",
    "usr/lib/firmware/rtl_bt/rtl8852cu_config.bin": "rtl8761bu_config.bin",
    "usr/lib/firmware/rtlwifi/rtl8723bs_nic.bin": "rtl8723bu_nic.bin",
}

FIRMWARE_FILES = {
    "@linux_firmware//:" + path: "usr/lib/firmware/" + path
    for path in FIRMWARE_SHA256
}

FIRMWARE_LICENSES = {
    "@linux_firmware//:LICENSES/" + name: "usr/share/licenses/linux-firmware/" + name
    for name in LICENSE_SHA256
}

FIRMWARE_LICENSE_NAMES = [
    "linux-firmware/" + name
    for name in sorted(LICENSE_SHA256)
]
