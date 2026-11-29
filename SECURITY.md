# Security Policy

## Scope & Authorized Use

This repository contains an educational and research OT/ICS cybersecurity laboratory simulating Modbus TCP false data injection attacks and Zeek network-based intrusion detection rules inside an isolated local Docker network (`172.30.0.0/24`).

- **Lab-Only Usage**: All attack simulation scripts (`modbus_ops.py`) and laboratory configurations are strictly intended for isolated, self-hosted, or explicitly authorized testing environments.
- **No Real Infrastructure Data**: All IP addresses, device configurations, packet captures (`run.pcap`), and log samples originate exclusively from local containerized simulations.
- **Localhost Binding**: The provided `docker-compose.yml` binds OpenPLC Runtime (`8443`) and FUXA (`1881`) exclusively to `127.0.0.1` to prevent accidental exposure to external networks.

## Third-Party Component Advisories

When recreating this lab, note that third-party OT software may be subject to upstream security advisories:

- **OpenPLC Runtime v4**: The initial `/api/create-user` endpoint allows unauthenticated creation of the first administrator account during bootstrap and is protected by JWT thereafter. Earlier versions (`<= 4.2.4`) were affected by [CVE-2026-126088](https://www.cve.org/CVERecord?id=CVE-2026-126088) (initialization race condition). Always initialize Runtime inside an isolated network and keep the image updated.

## Reporting Issues

If you identify any unintended credential, sensitive metadata, or security flaw in the scripts or configurations of this repository, please open a GitHub Security Advisory (private vulnerability report) or contact the maintainer (`MH.Lu`) directly via GitHub.
