# Installation and Mirrors

Run the installer as `root` on your **Master Server** (Ubuntu 20.04+, Debian 11+, AlmaLinux / Rocky / RHEL 9+, `amd64` or `arm64`).

If you omit the port number at the end, MControl generates a random port between `20000` and `55000` and prints the full panel login URL (with any generated Secret Web Path).

---

## Quick Install Commands

### Iran Master (ParsPack S3 Mirror)

```bash
# Stable panel + pre-cached Static Engines Bundle (recommended for Iran Master)
bash <(curl -fsSL https://c107328.parspack.net/c107328/MControl/install.sh) --mirror --full

# Stable panel only (lightweight)
bash <(curl -fsSL https://c107328.parspack.net/c107328/MControl/install.sh) --mirror --stable

# Rolling Beta + pre-cached Static Engines Bundle
bash <(curl -fsSL https://c107328.parspack.net/c107328/MControl/beta-latest/install.sh) --mirror --full-beta
```

### Foreign Master (GitHub Direct)

```bash
# Stable release (recommended for Foreign Master)
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh) --direct --stable

# Stable release + pre-cached Static Engines Bundle
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh) --direct --full

# Interactive menu
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh)
```

---

## Installer Flags Reference

| Flag | Behavior |
| --- | --- |
| `--mirror` | Pulls panel binary, agent, bundle & installer from ParsPack S3 Iran Mirror |
| `--direct` | Pulls artifacts directly from GitHub Releases |
| `--stable` | Installs the latest tagged production release (`vX.Y.Z`) |
| `--beta` | Installs the latest Rolling Beta build (`beta-latest`) |
| `--full` | Installs Stable + downloads the full offline Static Engines Bundle into Master cache |
| `--full-beta` | Installs Rolling Beta + downloads the full Static Engines Bundle |
| `--wipe` | Deletes existing panel data & SQLite database before clean install |
| `[port]` | Optional fixed port (e.g., `2053`) appended at the end of the command |

---

## Official Iran Mirror URLs (`ParsPack S3`)

| Resource | URL |
| --- | --- |
| **Stable Mirror Base** | `https://c107328.parspack.net/c107328/MControl` |
| **Beta Mirror Base** | `https://c107328.parspack.net/c107328/MControl/beta-latest` |
| **Installer (`install.sh`)** | `https://c107328.parspack.net/c107328/MControl/install.sh` |
| **Static Bundle (`amd64`)** | `https://c107328.parspack.net/c107328/MControl/mcontrol-bundle-linux-amd64.tar.gz` |
| **Master Panel (`amd64`)** | `https://c107328.parspack.net/c107328/MControl/mcontrol-linux-amd64` |
| **Peer Agent (`amd64`)** | `https://c107328.parspack.net/c107328/MControl/mcontrol-agent-linux-amd64` |
| **Manifest (`JSON`)** | `https://c107328.parspack.net/c107328/MControl/bundle-manifest.json` |

All release artifacts include `.sha256` checksum files. To point MControl at a private mirror, set `MCONTROL_MIRROR_BASE` or update **Settings ➔ Panel & Updates**.
