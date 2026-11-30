# Security Policy

## Scope & Authorized Use

This repository provides an educational and research OT/ICS cybersecurity lab that simulates Modbus TCP false data injection and evaluates Zeek-based detection rules inside an isolated local Docker network (`172.30.0.0/24`).

- **Lab-Only Usage**: Attack simulation scripts (`modbus_ops.py`) and lab configurations are intended only for isolated, self-hosted, or explicitly authorized test environments.
- **No Real Infrastructure Data**: All IP addresses, device settings, packet captures (`run.pcap`), and sample logs come from local containerized simulations.
- **Localhost Binding**: `docker-compose.yml` binds OpenPLC Runtime (`8443`) and FUXA (`1881`) to `127.0.0.1` to prevent accidental exposure to external networks.

## Third-Party Component Advisories

When recreating this lab, note that third-party OT software may carry upstream security advisories:

- **OpenPLC Runtime 4.4.0**: The `/api/create-user` endpoint permits unauthenticated creation of the first administrator account during initial bootstrap and requires JWT authentication thereafter. Per the official [CVE-2026-126088](https://www.cve.org/CVERecord?id=CVE-2026-126088) record (checked 2026-11-30), versions `0` through `4.2.4` are affected by an initialization race condition; OpenPLC Runtime `4.4.0` used in this lab is not affected. Initialize Runtime inside an isolated network and keep container images updated.

## Reporting Issues

If you find unintended credentials, sensitive metadata, or security flaws in this repository, please report them through GitHub Private Vulnerability Reporting (**Security → Advisories → Report a vulnerability**). For general non-sensitive documentation or reproduction issues, please open a GitHub Issue.
