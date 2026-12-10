# Changelog

## 1.2.1
- If the UDP port is already in use (e.g. by the UniFi Network Application), the add-on keeps retrying and shows a clear warning in the panel instead of silently not receiving logs
- Devices sending to any of the host's own IP addresses are shown as "sending here"

## 1.2.0
- Web interface in English and Hungarian, following the Home Assistant user's language
- Add-on log messages in English
- Icon and logo

## 1.1.0
- Device discovery on the local network (Gen2+), UDP target status per device
- Enable / disable UDP logging per device or for all selected devices, password support (digest auth)
- Guard mode: re-applies a lost UDP target on devices enabled from the panel
- Device names taken from the Shelly's own name
- Option translations (English, Hungarian)

## 1.0.2
- Timezone taken from Home Assistant (timestamps and day change in local time)
- Clean shutdown

## 1.0.1
- Several log entries in one UDP packet are split into separate lines
- Devices can be renamed in the panel

## 1.0.0
- First version: UDP collector, daily files per device, gzip + retention, size cap, ingress web view
