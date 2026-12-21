# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in this project, please **do not** open a public issue with exploit details.

Instead, please report it privately via GitHub Security Advisories (**Security → Report a vulnerability** on this repository).

Please include:
- Affected module and version / commit
- Clear steps to reproduce
- Impact assessment and suggested remediation (if available)

## Security Architecture Notes

- All device integrations (vSphere, Proxmox VE, Redfish, Synology, Cisco SNMP, FortiWAN, Cisco ASA) operate in **read-only mode**.
- Always bind backend monitor services to `127.0.0.1` or a private container network and expose only the SSO Portal (`:8088`) behind TLS.
- Never commit `.env`, `config.yaml`, `data/`, or `*.db` files to version control.
- Demo credentials (`admin` / `demo1234` in `docker-compose.demo.yml`) are strictly for local offline evaluation and must never be used in production.
