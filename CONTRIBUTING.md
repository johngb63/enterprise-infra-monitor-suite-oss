# Contributing

Thank you for your interest in contributing to **Enterprise Infrastructure Monitor Suite**!

## Guidelines

1. **No Real Infrastructure Data**: Never commit real internal IP addresses, hostnames, company domains, credentials, SNMP communities, API tokens, or raw logs from production environments.
   - Use RFC 5737 documentation IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) or generic `10.0.x.x` examples in tests, docs, and demo collectors.
   - Never hardcode IPs or device names in frontend JS/HTML logic—drive rendering by device `role`, `note`, or configuration metadata.
2. **Read-Only First**: Collectors must remain strictly read-only. Do not add mutating operations against managed network/server hardware.
3. **Run Module Tests**: Because each module defines its own `app` package, run `pytest` inside each modified module directory before opening a pull request:
   ```bash
   cd <module-dir>
   pytest -v
   ```
4. **Keep Offline Demo Working**: If you change data models or UI components, update the module's demo collector so `docker compose -f docker-compose.demo.yml up` stays accurate.

## Pull Request Process

1. Fork the repository and create a feature branch (`feat/...` or `fix/...`).
2. Add or update unit tests for your change.
3. Verify no secrets or private network identifiers were introduced.
4. Submit a clear pull request describing the motivation and testing performed.
