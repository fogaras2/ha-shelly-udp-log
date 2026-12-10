# Shelly UDP log for Home Assistant

[![Add repository to my Home Assistant](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Ffogaras2%2Fha-shelly-udp-log)

A Home Assistant add-on that continuously collects the **debug log of Shelly Gen2 / Gen3 / Gen4 devices** – no browser tab needs to stay open.

Shelly devices only show their debug log while the device's web page is open. This add-on receives the log over UDP instead, stores it per device and per day, rotates it automatically and gives you a live view right inside Home Assistant.

![Devices tab](docs/devices.png)

## Why I made this

One of my Shelly devices started misbehaving and Shelly support asked me for its debug log. The built-in log only runs while the device page is open in a browser, and I could not keep a browser open 24/7 for days until the fault showed up again. So I built a small collector that runs on Home Assistant and keeps the last few days of logs for every device – ready to send to support whenever the problem happens.

## Features

- **Continuous logging** over UDP (`Sys.SetConfig` → `debug.udp.addr`), one file per device per day:
  `/share/shelly_logs/<device-id>/<YYYY-MM-DD>.log`
- **Automatic rotation** – finished days are gzipped, anything older than the retention period is deleted, plus a total size cap.
- **Live web view** in the sidebar (Ingress): device list with status, live tail, text filter, error highlighting.
- **One-click download** of a single day or all logs of a device as a zip – ready for Shelly support.
- **Device discovery** – scans your local network, finds Shelly Gen2+ devices and shows where each one sends its log.
- **Enable / disable UDP logging** per device or for all selected devices with one click (password-protected devices supported).
- **Guard mode** – periodically re-applies the UDP target on devices you enabled, e.g. after a factory reset.
- **Device names** taken from the Shelly's own name; you can rename any device in the panel.

![Logs tab](docs/logs.png)

## Installation

1. Click the **Add repository** button above, or in Home Assistant go to
   **Settings → Add-ons → Add-on store → ⋮ → Repositories** and add:
   `https://github.com/fogaras2/ha-shelly-udp-log`
2. Install **Shelly UDP log**, enable **Start on boot** and **Show in sidebar**, then start it.
   The first start builds the container locally, which takes a few minutes on a Raspberry Pi.
3. Open **Shelly log** in the sidebar → **Devices** tab → **Scan network**.
4. Select your devices and click **Log here** – that's it.

You can also set it manually on a device: *Settings → Debug → UDP logs → Destination* = `<your-HA-IP>:5514`.

## Configuration

| Option | Default | Description |
|---|---|---|
| `udp_port` | `5514` | UDP port the collector listens on |
| `retention_days` | `3` | Keep today plus this many previous days |
| `max_total_gb` | `10` | Total size cap; the oldest files are deleted first |
| `shelly_password` | – | Password for protected Shelly devices (user `admin`) |
| `guard` | `true` | Re-apply the UDP target on devices enabled from the panel |
| `guard_minutes` | `30` | How often the guard checks |
| `scan_subnets` | – | Networks to scan, e.g. `192.168.1.0/24, 10.0.0.0/24` (default: the HA host's own network, max /22) |
| `target_host` | – | IP address the Shellys should send to (default: the HA host's own IP) |

## Recommendations and notes

- **Use an SSD, not an SD card.** The add-on writes continuously; with many devices that means hundreds of MB per day, which wears out SD cards quickly.
- **Tested on a Raspberry Pi** running Home Assistant OS from an SSD, with Shelly 1PM Mini Gen3/Gen4, 1PM Gen4, 1 Mini Gen3 and i4 Gen3.
- **Network load is negligible:** a chatty device sends about 1 kbit/s, so even 100 devices stay around 100 kbit/s.
- UDP is fire-and-forget: on a weak Wi-Fi link a few lines can be lost.
- **Running the UniFi Network Application add-on?** It also listens on UDP port 5514 (remote syslog). Set `udp_port` to another port, e.g. `5515` – the panel uses the configured port automatically when you enable logging on a device.
- **Gen1 devices are not supported** – they have no UDP debug log.
- The web interface follows your Home Assistant language: **Hungarian** for Hungarian, **English** for every other language.

## Command-line alternative

`tools/shelly_udp_set.py` sets or clears the UDP target on many devices from any computer on the same network (requires `pip install requests`):

```
python shelly_udp_set.py --scan 192.168.1.0/24 --status
python shelly_udp_set.py --scan 192.168.1.0/24 --target 192.168.1.10:5514 --password <pw>
python shelly_udp_set.py --scan 192.168.1.0/24 --off
```

## License

MIT
