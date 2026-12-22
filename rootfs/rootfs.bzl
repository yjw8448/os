"""The Gizlet OS base every board shares, for a target's debian_base.

A target adds board-specific configuration, optional services and notices.
"""

ROOTFS_DEBS = "@debian_trixie_arm64_base//:debs"

ROOTFS_SUITE = "trixie"

ROOTFS_DIRECTORIES = ["var/lib/gizlet"]

# Static system accounts created deterministically (NAME:ID:HOME):
# - gizlet-home (1000): owner of every profile's home/, whose group every app is in.
# - _pipewire (988): dedicated unprivileged account (UID/GID 988) running
#   system-wide PipeWire and WirePlumber.
ROOTFS_ACCOUNTS = [
    "gizlet-home:1000:/home",
    "_pipewire:988:/run/pipewire",
]

# Read-only Runtime 1 PipeWire client overlay layered onto retained pre-PipeWire
# Runtime 1 SquashFS images after `flash.sh --update` replaces rootfs while
# preserving /data.
ROOTFS_ARCHIVES = {
    "//runtime:pipewire-client-overlay": "usr/lib/gizlet/runtime-1-pw",
}

ROOTFS_FILES = {
    "//rootfs:etc/asound.conf": "etc/asound.conf",
    "//rootfs:etc/dbus-1/system.d/gizlet-pipewire-bluetooth.conf": "etc/dbus-1/system.d/gizlet-pipewire-bluetooth.conf",
    "//rootfs:etc/hostname": "etc/hostname",
    "//rootfs:etc/hosts": "etc/hosts",
    "//rootfs:etc/bluetooth/input.conf": "etc/bluetooth/input.conf",
    "//rootfs:etc/bluetooth/main.conf": "etc/bluetooth/main.conf",
    "//rootfs:etc/iwd/main.conf": "etc/iwd/main.conf",
    "//rootfs:etc/pipewire/client.conf.d/10-gizlet.conf": "etc/pipewire/client.conf.d/10-gizlet.conf",
    "//rootfs:etc/pipewire/pipewire.conf.d/10-gizlet-system.conf": "etc/pipewire/pipewire.conf.d/10-gizlet-system.conf",
    "//rootfs:etc/pipewire/pipewire.conf.d/20-gizlet-boost.conf": "etc/pipewire/pipewire.conf.d/20-gizlet-boost.conf",
    "//rootfs:etc/ssh/sshd_config.d/gizlet.conf": "etc/ssh/sshd_config.d/gizlet.conf",
    "//rootfs:etc/wireplumber/wireplumber.conf.d/10-gizlet-system.conf": "etc/wireplumber/wireplumber.conf.d/10-gizlet-system.conf",
    "//rootfs:etc/wireplumber/wireplumber.conf.d/20-gizlet-bluez.conf": "etc/wireplumber/wireplumber.conf.d/20-gizlet-bluez.conf",
    "//rootfs:etc/wireplumber/wireplumber.conf.d/30-gizlet-priority.conf": "etc/wireplumber/wireplumber.conf.d/30-gizlet-priority.conf",
    "//rootfs:usr/lib/gizlet/inputrc": "usr/lib/gizlet/inputrc",
    "//launcher:assets/tf1-apps-README.md": "usr/lib/gizlet/apps-README.md",
    "//runtime:gizlet-boost-ladspa": "usr/lib/ladspa/libgizlet_boost_ladspa.so",
    # Its presence tells the Launcher that launcher-release and gizlet-ota-boot follow
    # the system update channel, so Settings can offer it.
    "//rootfs:usr/lib/gizlet/features/system-channel": "usr/lib/gizlet/features/system-channel",
    # The release versions and system update channel, as launcher-release,
    # gizlet-ota-boot and gizlet-mount-data read them: they source this file.
    "//rootfs:usr/lib/gizlet/release-rules": "usr/lib/gizlet/release-rules",
    "//rootfs:usr/lib/sysctl.d/gizlet.conf": "usr/lib/sysctl.d/gizlet.conf",
    "//rootfs:usr/lib/systemd/network/19-gizlet-usb-gadget.network": "usr/lib/systemd/network/19-gizlet-usb-gadget.network",
    "//rootfs:usr/lib/systemd/network/20-gizlet-wired.network": "usr/lib/systemd/network/20-gizlet-wired.network",
    "//rootfs:usr/lib/systemd/network/69-gizlet-usb-gadget.link": "usr/lib/systemd/network/69-gizlet-usb-gadget.link",
    "//rootfs:usr/lib/systemd/network/70-gizlet-wlan.link": "usr/lib/systemd/network/70-gizlet-wlan.link",
    "//rootfs:usr/lib/systemd/system/iwd.service.d/gizlet.conf": "usr/lib/systemd/system/iwd.service.d/gizlet.conf",
    "//rootfs:usr/lib/systemd/system/pipewire-manager.socket": "usr/lib/systemd/system/pipewire-manager.socket",
    "//rootfs:usr/lib/systemd/system/pipewire.service": "usr/lib/systemd/system/pipewire.service",
    "//rootfs:usr/lib/systemd/system/pipewire.socket": "usr/lib/systemd/system/pipewire.socket",
    "//rootfs:usr/lib/systemd/system/ssh.service.d/gizlet.conf": "usr/lib/systemd/system/ssh.service.d/gizlet.conf",
    "//rootfs:usr/lib/systemd/system/wireplumber.service": "usr/lib/systemd/system/wireplumber.service",
    "//rootfs:usr/lib/systemd/journald.conf.d/gizlet.conf": "usr/lib/systemd/journald.conf.d/gizlet.conf",
    "//rootfs:usr/lib/systemd/resolved.conf.d/gizlet.conf": "usr/lib/systemd/resolved.conf.d/gizlet.conf",
    "//rootfs:usr/lib/systemd/system.conf.d/gizlet.conf": "usr/lib/systemd/system.conf.d/gizlet.conf",
    "//rootfs:usr/lib/systemd/timesyncd.conf.d/gizlet.conf": "usr/lib/systemd/timesyncd.conf.d/gizlet.conf",
    "//rootfs:usr/lib/systemd/system/gizlet-boot-log.service": "usr/lib/systemd/system/gizlet-boot-log.service",
    "//rootfs:usr/lib/systemd/system/gizlet-bt-remote.service": "usr/lib/systemd/system/gizlet-bt-remote.service",
    "//rootfs:usr/lib/systemd/system/gizlet-castd.service": "usr/lib/systemd/system/gizlet-castd.service",
    "//rootfs:usr/lib/systemd/system/gizlet-data.service": "usr/lib/systemd/system/gizlet-data.service",
    "//rootfs:usr/lib/systemd/system/gizlet-hostname.service": "usr/lib/systemd/system/gizlet-hostname.service",
    "//rootfs:usr/lib/systemd/system/gizlet-inbox.service": "usr/lib/systemd/system/gizlet-inbox.service",
    "//rootfs:usr/lib/systemd/system/gizlet-lan.service": "usr/lib/systemd/system/gizlet-lan.service",
    "//rootfs:usr/lib/systemd/system/gizlet-late-log.service": "usr/lib/systemd/system/gizlet-late-log.service",
    "//rootfs:usr/lib/systemd/system/gizlet-late-log.timer": "usr/lib/systemd/system/gizlet-late-log.timer",
    "//services/session:gizlet-session.service": "usr/lib/systemd/system/gizlet-session.service",
    "//services/splash:gizlet-splash.service": "usr/lib/systemd/system/gizlet-splash.service",
    "//rootfs:usr/lib/systemd/system/gizlet-services.service": "usr/lib/systemd/system/gizlet-services.service",
    "//rootfs:usr/lib/systemd/system/gizlet-shutdown-log.service": "usr/lib/systemd/system/gizlet-shutdown-log.service",
    "//rootfs:usr/lib/systemd/system/gizlet-ssh.service": "usr/lib/systemd/system/gizlet-ssh.service",
    "//rootfs:usr/lib/systemd/system/gizlet-storage-migrate.service": "usr/lib/systemd/system/gizlet-storage-migrate.service",
    "//rootfs:usr/lib/systemd/system/gizlet-switches.service": "usr/lib/systemd/system/gizlet-switches.service",
    "//rootfs:usr/lib/systemd/system/gizlet-usb-change@.service": "usr/lib/systemd/system/gizlet-usb-change@.service",
    "//rootfs:usr/lib/systemd/system/gizlet-usb-mode.service": "usr/lib/systemd/system/gizlet-usb-mode.service",
    "//rootfs:usr/lib/systemd/system/gizlet-usb-relay.service": "usr/lib/systemd/system/gizlet-usb-relay.service",
    "//rootfs:usr/lib/systemd/system/gizlet-usb-storage@.service": "usr/lib/systemd/system/gizlet-usb-storage@.service",
    "//rootfs:usr/lib/systemd/system/gizlet-var.service": "usr/lib/systemd/system/gizlet-var.service",
    "//rootfs:usr/lib/systemd/system/xf35h-rgb.service": "usr/lib/systemd/system/xf35h-rgb.service",
    "//rootfs:usr/local/bin/xf35h-rgb": "usr/local/bin/xf35h-rgb",
    "//rootfs:usr/lib/tmpfiles.d/gizlet-pipewire.conf": "usr/lib/tmpfiles.d/gizlet-pipewire.conf",
    "//rootfs:usr/lib/udev/rules.d/90-gizlet-gamepad-leds.rules": "usr/lib/udev/rules.d/90-gizlet-gamepad-leds.rules",
    "//rootfs:usr/lib/udev/rules.d/90-gizlet-hostname.rules": "usr/lib/udev/rules.d/90-gizlet-hostname.rules",
    "//rootfs:usr/lib/udev/rules.d/90-gizlet-usb-storage.rules": "usr/lib/udev/rules.d/90-gizlet-usb-storage.rules",
    "//rootfs:usr/lib/udev/rules.d/90-gizlet-wired-resolved.rules": "usr/lib/udev/rules.d/90-gizlet-wired-resolved.rules",
    "//rootfs:usr/share/alsa/init/postinit/10-gizlet-sun4i.conf": "usr/share/alsa/init/postinit/10-gizlet-sun4i.conf",
    "//rootfs:usr/share/usb_modeswitch/0bda-1a2b.conf": "usr/share/usb_modeswitch/0bda:1a2b",
    "//rootfs:usr/lib/gizlet/launcher/allowed_signers": "usr/lib/gizlet/launcher/allowed_signers",
    "//launcher:assets/launcher-readme.md": "usr/lib/gizlet/launcher-audio-readme.md",
    "//third_party/glibc:LGPL-2.1": "usr/share/licenses/glibc-LGPL-2.1",
    "//launcher:UNICODE-LICENSE.txt": "usr/share/licenses/gizlet-launcher/UNICODE-LICENSE.txt",
    # Fonts and offline IME dictionaries built into the launcher, from the rayui release it locks.
    "@launcher_crates//:rayui/fonts/DroidSansFallback-LICENSE.txt": "usr/share/licenses/gizlet-launcher/DroidSansFallback-LICENSE.txt",
    "@launcher_crates//:rayui/fonts/Inter-OFL.txt": "usr/share/licenses/gizlet-launcher/Inter-OFL.txt",
    "@launcher_crates//:rayui/fonts/SpaceGrotesk-OFL.txt": "usr/share/licenses/gizlet-launcher/SpaceGrotesk-OFL.txt",
    "@launcher_crates//:rayui/assets/ime/NOTICES.txt": "usr/share/licenses/gizlet-launcher/IME-NOTICES.txt",
    "@gizlet_lan//:LICENSE-MIT": "usr/share/licenses/gizlet-lan/LICENSE-MIT",
    "@gizlet_lan//:LICENSE-APACHE": "usr/share/licenses/gizlet-lan/LICENSE-APACHE",
}

ROOTFS_EXECUTABLES = {
    "//services/session:boot-session": "usr/lib/gizlet/boot-session",
    "//rootfs:usr/lib/gizlet/gizlet-boot-device": "usr/lib/gizlet/gizlet-boot-device",
    "//rootfs:usr/lib/gizlet/gizlet-mount-boot": "usr/lib/gizlet/gizlet-mount-boot",
    "//rootfs:usr/lib/gizlet/gizlet-mount-data": "usr/lib/gizlet/gizlet-mount-data",
    "//rootfs:usr/lib/gizlet/gizlet-runtime": "usr/lib/gizlet/gizlet-runtime",
    "//rootfs:usr/lib/gizlet/gizlet-ota-boot": "usr/lib/gizlet/gizlet-ota-boot",
    "//rootfs:usr/lib/gizlet/gizlet-setup": "usr/lib/gizlet/gizlet-setup",
    "//rootfs:usr/lib/gizlet/gizlet-ssh": "usr/lib/gizlet/gizlet-ssh",
    "//rootfs:usr/lib/gizlet/gizlet-switch": "usr/lib/gizlet/gizlet-switch",
    "//rootfs:usr/lib/gizlet/gizlet-usb-eject": "usr/lib/gizlet/gizlet-usb-eject",
    "//rootfs:usr/lib/gizlet/gizlet-usb-mode": "usr/lib/gizlet/gizlet-usb-mode",
    "//rootfs:usr/lib/gizlet/gizlet-usb-storage": "usr/lib/gizlet/gizlet-usb-storage",
    "//rootfs:usr/lib/gizlet/gizlet-var": "usr/lib/gizlet/gizlet-var",
    "//rootfs:usr/lib/gizlet/save-boot-log": "usr/lib/gizlet/save-boot-log",
    "//rootfs:usr/local/bin/mcu_led": "usr/local/bin/mcu_led",
    # The launcher runs against Gizlet runtime 1 (its raylib, Mesa and glibc)
    # through its start script; the CLI uses the base system's loader.
    "//launcher:gizlet-launcher": "usr/lib/gizlet/launcher/bin/gizlet-launcher",
    "//launcher:gizlet-cli": "usr/lib/gizlet/launcher/bin/cli",
    "//launcher:start.sh": "usr/lib/gizlet/launcher/start",
    "//rootfs:usr/lib/gizlet/launcher-release": "usr/lib/gizlet/launcher-release",
    "//services/session:booter": "usr/lib/gizlet/gizlet-booter",
    "//services/splash:splash": "usr/lib/gizlet/gizlet-splash",
    "@gizlet_lan//:gizlet-lan": "usr/lib/gizlet/gizlet-lan",
}

ROOTFS_ENABLE = [
    # bluetoothd and gizlet-bt-remote, wanted by bluetooth.target, which udev
    # pulls in when a controller appears: they start once one is plugged in, not at boot.
    "bluetooth.service",
    "gizlet-boot-log.service",
    "gizlet-bt-remote.service",
    "gizlet-data.service",
    "gizlet-hostname.service",
    # The changes a computer left on the card, and device/info.json, at every boot.
    "gizlet-inbox.service",
    "gizlet-late-log.timer",
    # The services installed with `gizlet install` that start at boot.
    "gizlet-services.service",
    "gizlet-session.service",
    "gizlet-shutdown-log.service",
    # The boot splash, from early boot until the Launcher takes the display.
    "gizlet-splash.service",
    "gizlet-storage-migrate.service",
    "gizlet-switches.service",
    "gizlet-usb-mode.service",
    "gizlet-var.service",
    # System-wide PipeWire + WirePlumber unified audio graph.
    "pipewire-manager.socket",
    "pipewire.service",
    "pipewire.socket",
    "wireplumber.service",
    # Automatic DHCP and Link-Local for wired USB Ethernet, phone tethering and USB gadget (usb0).
    "systemd-networkd.service",
    # The clock from the network once Wi-Fi is up; the RK817 RTC keeps it across reboots.
    "systemd-timesyncd.service",
    # XF35H joystick RGB ring (no-op on other boards via DTB compatible check).
    "xf35h-rgb.service",
]

# The read-only base cannot change /etc/localtime, so it points into /run, where
# `gizlet-switch apply-timezone` links the zone chosen in the launcher at boot
# (gizlet-data.service). Until then, or without a data partition, it is UTC.
ROOTFS_SYMLINKS = {
    "data": "/var/lib/gizlet",
    "etc/localtime": "/run/gizlet-localtime",
    "usr/bin/gizlet": "/usr/lib/gizlet/launcher-release",
}

# Started by gizlet-switches.service from /var/lib/gizlet/device/settings/switches/
# (Wi-Fi defaults to on on a fresh card; ssh defaults to off). Debian enables
# sshd. systemd-resolved, which would otherwise start beside gizlet-data.service
# and read the card with it, starts with iwd or wired/gadget udev rules.
ROOTFS_DISABLE = [
    "ssh.service",
    "systemd-resolved.service",
]

# The session owns the console and the launcher the LCD, so no getty runs.
# Each boot looks like a first boot to systemd (the machine ID is not kept), and
# the read-only base never updates its packages: its /var, in RAM, would
# otherwise look updated on every boot and rebuild the journal catalog before
# the session starts. e2scrub checks ext4 on LVM, which a card does not have,
# yet its reaper takes seconds of every boot.
ROOTFS_MASK = [
    "apt-daily-upgrade.timer",
    "apt-daily.timer",
    "e2scrub_all.timer",
    "e2scrub_reap.service",
    "getty@.service",
    "serial-getty@.service",
    "systemd-firstboot.service",
    "systemd-journal-catalog-update.service",
    "systemd-networkd-wait-online.service",
    "systemd-update-done.service",
]

# Notices under /usr/share/licenses besides each Debian package's copyright file.
ROOTFS_LICENSES = [
    "glibc-LGPL-2.1",
    "gizlet-launcher/DroidSansFallback-LICENSE.txt",
    "gizlet-launcher/IME-NOTICES.txt",
    "gizlet-launcher/Inter-OFL.txt",
    "gizlet-launcher/SpaceGrotesk-OFL.txt",
    "gizlet-launcher/UNICODE-LICENSE.txt",
    "gizlet-lan/LICENSE-MIT",
    "gizlet-lan/LICENSE-APACHE",
]
