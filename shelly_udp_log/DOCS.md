# Shelly UDP log

Continuously collects the debug log of Shelly Gen2 / Gen3 / Gen4 devices over UDP – no browser tab needs to stay open.

## Getting started

1. Start the add-on and open **Shelly log** in the sidebar.
2. On the **Devices** (Eszközök) tab click **Scan network** (Keresés a hálózaton).
3. Select the devices and click **Log here** (log ide).

Logs are stored in `/share/shelly_logs/<device-id>/<YYYY-MM-DD>.log`. Finished days are gzipped and files older than `retention_days` are deleted automatically. On the **Logs** (Logok) tab you can follow a device live, filter lines and download a day or all logs as a zip for Shelly support.

## Options

- **udp_port** – UDP port to listen on (default 5514).
- **retention_days** – keep today plus this many previous days (default 3).
- **max_total_gb** – total size cap; oldest files are removed first.
- **shelly_password** – password of protected devices (user `admin`).
- **guard** / **guard_minutes** – periodically re-apply the UDP target on devices enabled from the panel.
- **scan_subnets** – networks to scan, comma separated (default: the host's own network, max /22).
- **target_host** – IP the devices should send to (default: the host's own IP).

## Notes

- Recommended to run Home Assistant from an **SSD**; continuous writes wear out SD cards.
- Gen1 devices have no UDP debug log and are listed as unsupported.
