# 2. Installation and First Login

## Install the Master

Run as `root` on the server that will host the panel:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh)
```

The installer detects the CPU architecture (`amd64` or `arm64`), creates the `mcontrol` systemd service, installs the `mcontrol` command, and falls back to a mirror if GitHub is slow or blocked.

### Non-interactive install

Set variables before the command to choose the port, a secret web path, and the download source:

```bash
MC_PORT=8338 MC_WEB_PATH=/panel-x9k2 MC_SOURCE=mirror \
  bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh)
```

| Variable | Default | Meaning |
| --- | --- | --- |
| `MC_PORT` | `8338` (or random high port) | Port the panel listens on |
| `MC_WEB_PATH` | `/` | Secret URL prefix such as `/admin-7f2a`. Requests to the root return `404`. |
| `MC_SOURCE` | `auto` | `github`, `mirror`, or `beta` |
| `MC_BIND` | `0.0.0.0` | Bind address. Use `127.0.0.1` when a reverse proxy sits in front. |

## First login and hardening

1. Open `http(s)://<master-ip>:<port><web-path>`.
2. Set a strong admin password (14 characters or more).
3. Enable **TOTP 2FA** under **Settings ➔ Security**.
4. Keep the web path non-guessable.
5. Issue HTTPS for the panel domain (see [SSL certificates](07-ssl-certificates.md)).

## Check the service

```bash
systemctl status mcontrol
journalctl -u mcontrol -f
```

## The `mcontrol` command

Run `mcontrol` to open the menu:

| Option | Action |
| --- | --- |
| 1 / 2 / 3 | Restart, start, stop the service |
| 4 | Show the last 40 log lines |
| 5 | Show current settings |
| 6 | Change the port |
| 7 | Change the web path |
| 8 | Disable 2FA |
| 9 | Remove HTTPS certificates and return to HTTP |
| 10 | Back up the data directory to `/root/mcontrol-backup-<timestamp>.tar.gz` |
| 11 | Reset credentials |
| 12 | Reset panel settings |
| 13 | Update (SHA-256 verified) |
| 14 | Uninstall |

### Update sources (option 13)

| # | Source |
| --- | --- |
| 1 | Stable, Iran mirror |
| 2 | Stable, GitHub |
| 3 | Beta, Iran mirror |
| 4 | Beta, GitHub |

If an update fails with a `SHA-256 mismatch`, the file is not trusted. Choose a different source and try again.

Next: [Adding servers](03-adding-servers.md).
