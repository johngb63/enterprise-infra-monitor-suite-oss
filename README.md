# Enterprise Infrastructure Monitor Suite

[English](README.md) | [繁體中文](README.zh-TW.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Docker Demo](https://img.shields.io/badge/Docker-One--Click%20Demo-2496ED.svg)](#quick-start-zero-config-offline-demo)
[![Security: Read-Only](https://img.shields.io/badge/Security-Read--Only%20Collectors-brightgreen.svg)](SECURITY.md)

A modular, self-hosted **enterprise infrastructure monitoring & NOC dashboard suite** built for sysadmins and network engineers. It unifies virtualization, FC SAN / iSCSI / NAS storage, multi-vendor server out-of-band (OOB) hardware, Cisco switching with CDP/LLDP topology, firewall/VPN security telemetry, and a bidirectional Telegram operations bot behind a single SSO portal.

> **Try it in 60 seconds with zero hardware or credentials** using the built-in offline demo mode (`docker compose -f docker-compose.demo.yml up -d --build`).

---

## Screenshots (Offline Demo Mode)

| End-to-End Live Topology (SSO Portal) | Proxmox VE Cluster Dashboard |
|---|---|
| ![End-to-End Live Topology](docs/screenshots/topology.png) | ![Proxmox VE Dashboard](docs/screenshots/proxmox-dashboard.png) |

---

## Architecture

```mermaid
flowchart LR
    User["Operator Browser"] --> Portal["SSO Portal (:8088)<br/>Single Sign-On + Unified NOC Wall"]
    Portal --> ASA["ASA VPN Monitor<br/>127.0.0.1:8080"]
    Portal --> FW["FortiWAN Monitor<br/>127.0.0.1:8081"]
    Portal --> PVE["Proxmox VE Monitor<br/>127.0.0.1:8082"]
    Portal --> VS["VMware vSphere Monitor<br/>127.0.0.1:8083"]
    Portal --> HW["Hardware & NAS Monitor<br/>127.0.0.1:8084"]
    Portal --> GS["Guest & Service Monitor<br/>127.0.0.1:8085"]
    Portal --> NET["Network Switch Monitor<br/>127.0.0.1:8086"]

    VS --> VC["vCenter / ESXi API + FC HBA"]
    VS --> CIMC["Cisco IMC XML API"]
    HW --> RF["Redfish API<br/>(Dell iDRAC / Fujitsu iRMC / HPE iLO)"]
    HW --> SYNO["Synology SNMP / DSM API"]
    NET --> SW["Cisco IOS / IOS-XE / C1300<br/>SNMPv2c/v3 + ICMP + CDP/LLDP"]
    GS --> PVE & VS

    TG["Telegram Notifier Bot<br/>Alert State Machine + Daily Digest + /status"] --> ASA & FW & PVE & VS & HW & GS & NET
```

---

## Modules

> **Pick only what you need — you do NOT need matching hardware or all 7 dashboards.**  
> Most modules use standard protocols (Proxmox API, vSphere API, DMTF Redfish, Synology SNMP/DSM, `generic_snmp`, `icmp_only`). Run only the modules for the gear you own and point `portal` / `telegram-notifier` to them:
> - **Homelab / Small IT (Proxmox + NAS + Alerts):** `proxmox-monitor` + `hardware-nas-monitor` + `telegram-notifier`
> - **VMware + Networking:** `vsphere-monitor` + `network-monitor` (`generic_snmp` / `icmp_only` / Cisco) + `portal`
> - **Multi-vendor Server OOB Only:** `hardware-nas-monitor` (Dell iDRAC / HPE iLO / Fujitsu iRMC / Lenovo XCC)
> - **Vendor-specific (optional):** `asa-vpn-monitor` (Cisco ASA), `fortiwan-monitor` (Fortinet FortiWAN), plus optional MD3820f / Cisco IMC plugins inside `vsphere-monitor`

| Directory | Default Internal Port | Purpose & Key Features |
|---|---|---|
| `portal/` | `0.0.0.0:8088` | **Unified SSO Gateway & NOC Overview** with an end-to-end live topology diagram. Isolates all backend monitors on localhost / internal Docker network. |
| `vsphere-monitor/` | `127.0.0.1:8083` | Read-only VMware vSphere 6.5+ monitor: clusters, ESXi hosts, VM CPU Ready & guest disk, cert expiry, snapshot audit, N-1 capacity, FC HBA, Dell MD3820f, Cisco IMC. |
| `proxmox-monitor/` | `127.0.0.1:8082` | Proxmox VE Cluster monitor: node quorum, VMs, iSCSI/NFS/LVM storage pools, PBS backup coverage, config drift checks, and trend charts. |
| `hardware-nas-monitor/` | `127.0.0.1:8084` | **DMTF Redfish** (Dell iDRAC, Fujitsu iRMC, HPE iLO, Lenovo XCC) disks/RAID/PSU/fan/thermals + **Synology NAS** (read-only SNMPv2c/v3 or DSM API, volumes, S.M.A.R.T.). |
| `guest-service-monitor/` | `127.0.0.1:8085` | **Agentless Guest VM & Critical Service Monitor**: syncs expected VM inventory from PVE & vSphere, MAC→ARP IP lookup, SQL/Web/AD/TACACS+ port checks, HTTPS cert expiry, parent-host alert suppression. |
| `network-monitor/` | `127.0.0.1:8086` | **Enterprise Switch & Topology Monitor**: Cisco Catalyst IOS/IOS-XE & C1300 RADLAN MIB read-only SNMPv2c/v3, ICMP liveness, 64-bit interface traffic & error/discard deltas, Port-Channel health, CDP/LLDP auto-topology, and 1U rack panel visualizer. |
| `fortiwan-monitor/` | `127.0.0.1:8081` | Fortinet FortiWAN multi-WAN throughput, session counts, syslog security analysis, and cross-device threat correlation. |
| `asa-vpn-monitor/` | `127.0.0.1:8080` | Cisco ASA VPN active sessions, IPsec SA health, failed login tracking, and brute-force detection. |
| `telegram-notifier/` | Background worker | Unified polling with debounced alert state machine (`firing` → `resolved`), cooldown control, daily health digest, and interactive bot commands (`/status`, `/alerts`, `/report`, `/level`). |

---

## Quick Start (Zero-Config Offline Demo)

Run all 7 dashboards behind the SSO Portal with simulated realistic enterprise data—no devices or secrets required:

```bash
git clone https://github.com/johngb63/enterprise-infra-monitor-suite-oss.git
cd enterprise-infra-monitor-suite-oss
docker compose -f docker-compose.demo.yml up -d --build
```

Open **`http://127.0.0.1:8088`** in your browser.
- **Demo credentials**: `admin` / `demo1234` *(local demo only—never use in production)*

---

## Production Deployment

### Option A: Docker Compose

1. **Create your `.env` file**
   ```bash
   cp .env.example .env
   chmod 600 .env
   # Edit .env with your real read-only credentials, SNMP communities, and tokens
   ```

2. **Copy module config templates** (all `config.yaml` and `.env` files are git-ignored)
   ```bash
   cp deploy/portal.docker.example.yaml portal/config.yaml
   cp deploy/telegram.docker.example.yaml telegram-notifier/config.yaml
   for m in asa-vpn-monitor fortiwan-monitor proxmox-monitor vsphere-monitor hardware-nas-monitor guest-service-monitor network-monitor; do
     if [ -f "$m/config.example.yaml" ]; then
       cp "$m/config.example.yaml" "$m/config.yaml"
     fi
   done
   ```

3. **Start the suite**
   ```bash
   docker compose up -d --build

   # Optional: enable the Telegram notifier bot
   docker compose --profile telegram up -d --build
   ```

4. **Place behind a TLS reverse proxy**. The Portal publishes to `127.0.0.1` by default. See `deploy/nginx-https.conf.example` for an Nginx example.

Compose passes only the environment variables listed for each service in `docker-compose.yml`. If an existing module config references a custom environment variable, add it to that service's `environment` in a local Compose override. For Proxmox, use `PVE_TOKEN_SECRET` in `.env`.

Guest Service Monitor verifies HTTPS probe and Proxmox discovery certificates by default. For an internal CA, set `ca_bundle_path` on the relevant endpoint or Proxmox discovery node and mount the PEM file read-only at that path using a Compose override. Use a URL or SNI hostname that matches the certificate. For intentional legacy exceptions, set `verify_ssl: false` on the affected entry.

### Option B: Native Linux + systemd

Each module ships with a hardened systemd unit file under `<module>/deploy/*.service`. Run inside per-module Python virtualenvs with `/etc/*.env` (`chmod 640`).

---

## Running Tests

Each sub-service uses its own `app` package namespace, so run `pytest` per module:

```bash
for d in portal hardware-nas-monitor vsphere-monitor telegram-notifier proxmox-monitor fortiwan-monitor asa-vpn-monitor network-monitor guest-service-monitor; do
  if [ -d "$d/tests" ]; then
    echo "=== Testing $d ==="
    (cd "$d" && pytest -q)
  fi
done
```

---

## Security Design

- **Read-only by design**: All collectors query read-only APIs or SNMP; no configuration changes are ever pushed to managed devices.
- **Minimal attack surface**: Backend monitors bind to `127.0.0.1` or an isolated Docker bridge; only the authenticated SSO Portal (`:8088`) is exposed.
- **Least privilege**: Services run as a non-root user (`monitor`) with hardened systemd sandboxing.
- **No secrets in Git**: Credentials and tokens are injected via environment variables. `.gitignore` excludes `.env`, `config.yaml`, `data/`, and SQLite files. See [SECURITY.md](SECURITY.md) for reporting guidelines.

---

## Contributing

Contributions, bug reports, new vendor MIB/Redfish profiles, and UI improvements are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.

## License

Released under the [MIT License](LICENSE). Copyright (c) 2026 Mingyuan Chang (`johngb63`).
