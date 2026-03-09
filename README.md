# 🛡️ Virtualized Enterprise Security Lab — pfSense / OPNsense

> **Architecture Standard:** Zero-Trust Network Architecture (ZTNA) · Micro-segmentation · SASE-aligned  
> **Firewall Platform:** pfSense CE 2.7+ / OPNsense 24.x  
> **Virtualization:** Proxmox VE 8.x / VMware ESXi 8.x  
> **Last Reviewed:** March 2026

---

## 📐 Overview

This repository documents a production-grade **Virtualized Enterprise Security Lab** implementing a 4-zone, micro-segmented network architecture modeled on 2026 ZTNA principles. All inter-zone traffic is subject to stateful packet inspection (SPI) via Suricata IDS/IPS before routing decisions are made. No implicit trust is granted to any zone — including the management plane.

---

## 🗺️ 4-Zone Network Architecture (Zero-Trust Design)

### Architecture Philosophy

This design enforces **Zero-Trust Network Access (ZTNA)** at every boundary. Each zone is treated as an independent security domain. Traffic between zones is only permitted via explicit allow rules with documented security justification. All other traffic hits the **Default Deny** rule and is logged to the central syslog server.

```
┌─────────────────────────────────────────────────────────────────┐
│                    INTERNET (WAN / Upstream ISP)                │
└──────────────────────────┬──────────────────────────────────────┘
                           │
                  ┌────────▼────────┐
                  │  pfSense /      │  ◄── Suricata IDS/IPS (WAN)
                  │  OPNsense FW    │  ◄── pfBlockerNG / DNSBL
                  │  (Hypervisor)   │  ◄── Alias-based threat feeds
                  └─┬──────┬──────┬─┘
          ┌─────────┘      │      └──────────────┐
          │                │                     │
    ┌─────▼─────┐   ┌──────▼──────┐   ┌─────────▼────┐   ┌──────────┐
    │ MGMT Zone │   │  PROD Zone  │   │  IOT/GUEST   │   │   DMZ    │
    │ VLAN 10   │   │  VLAN 20    │   │  VLAN 30/40  │   │  VLAN 50 │
    └───────────┘   └─────────────┘   └──────────────┘   └──────────┘
```

---

### Zone 1 — MGMT (Management) Zone · `VLAN 10`

| Parameter             | Value                        |
|-----------------------|------------------------------|
| **Subnet**            | `10.0.10.0/28`               |
| **Gateway**           | `10.0.10.1`                  |
| **VLAN ID**           | `10`                         |
| **Purpose**           | Out-of-Band (OOB) firewall admin, jump-host access, syslog aggregation |
| **Access Model**      | Permit-list only — explicit IPs/MACs |
| **MFA Required**      | Yes — TOTP via RADIUS (FreeRADIUS) |
| **Egress Policy**     | No internet access. Inter-zone: denied by default |

**Key Rules:**
- Only the **designated admin jump-host** (`10.0.10.5/32`) may access the pfSense WebGUI on port `443`.
- SSH access to firewall: restricted to `10.0.10.5/32`, key-based auth only, no password logins.
- Syslog receiver (Graylog/ELK) at `10.0.10.20` accepts all zone log streams on UDP `514`.
- **Anti-spoofing** enabled on MGMT interface; RFC 1918 block enforced on WAN ingress.
- All MGMT zone access events generate `HIGH` severity alerts in Suricata.

---

### Zone 2 — PROD (Production) Zone · `VLAN 20`

| Parameter             | Value                        |
|-----------------------|------------------------------|
| **Subnet**            | `10.0.20.0/24`               |
| **Gateway**           | `10.0.20.1`                  |
| **VLAN ID**           | `20`                         |
| **Purpose**           | Internal application servers, microservices, database layer |
| **Access Model**      | mTLS required for all E-W service comms (SPIFFE/SVID identity) |
| **Egress Policy**     | Restricted — only approved destinations via URL filtering |

**Key Rules:**
- **Mutual TLS (mTLS)** is enforced at the application layer for all East-West service communication. Certificate issuance managed by an internal **SPIFFE/Tornjak** PKI.
- Internal DNS resolution only — queries forwarded to `10.0.10.25` (BIND9/Unbound), never directly to public resolvers.
- No direct inbound access from IOT/GUEST or DMZ — all access must traverse the firewall rule chain.
- Micro-segmentation sub-rules implemented per application tier (Web → App → DB) using **host aliases**.
- TLS 1.3 minimum enforced; TLS 1.0/1.1 blocked via alias-based rule.

---

### Zone 3 — IOT / GUEST Zone · `VLAN 30` (IoT) / `VLAN 40` (Guest)

| Parameter             | Value (IoT)        | Value (Guest)      |
|-----------------------|--------------------|--------------------|
| **Subnet (IoT)**      | `10.0.30.0/24`     | `10.0.40.0/24`     |
| **VLAN ID**           | `30`               | `40`               |
| **Purpose**           | Smart devices, OT endpoints | Visitor Wi-Fi, BYOD |
| **Client Isolation**  | ✅ Enabled (AP-level + FW) | ✅ Enabled          |
| **Egress Policy**     | DNS (`53`) + NTP (`123`) + Internet-only | DNS + HTTP/S + Internet only |

**Key Rules:**
- **Client Isolation** enforced at both the wireless access point level and firewall level — devices on VLAN 30/40 cannot communicate directly with each other or with any other zone (MGMT, PROD, DMZ).
- Permitted outbound ports: **DNS** (`53/UDP`), **NTP** (`123/UDP`), **HTTP** (`80/TCP`), **HTTPS** (`443/TCP`).
- **All other traffic is dropped** and logged. A `Known_Malicious_IPs` alias (Firehol + Spamhaus sourced) blocks any connection to/from flagged IP ranges.
- DHCP leases expire every `4 hours` for Guest; IoT uses static DHCP reservations by MAC.
- pfBlockerNG DNSBL active — blocks malware C2 domains at DNS resolution layer.
- Suricata rule set `et/iot` is applied to monitor IOT traffic for known IoT-specific exploit patterns.

---

### Zone 4 — DMZ (Demilitarized Zone) · `VLAN 50`

| Parameter             | Value                        |
|-----------------------|------------------------------|
| **Subnet**            | `10.0.50.0/24`               |
| **Gateway**           | `10.0.50.1`                  |
| **VLAN ID**           | `50`                         |
| **Purpose**           | Public-facing web, reverse proxy, mail relay |
| **Hairpin NAT**       | ✅ Configured (Reflection NAT) |
| **Egress Policy**     | Internet: limited to required ports. PROD: API calls via strict allow-list. |

**Key Rules:**
- **Hairpin NAT (NAT Reflection)** enabled for LAN clients accessing public FQDN of DMZ-hosted services. Configured under `Firewall > NAT > Outbound` with `NAT Reflection = Enable (Pure NAT)`.
- Inbound WAN allow rules: `80/TCP`, `443/TCP` only, directed to a NGINX reverse proxy (`10.0.50.10`).
- DMZ → PROD: only permit specific API call ports per strict alias `DMZ_ALLOWED_PROD_PORTS`.
- SSH to DMZ hosts: disabled from WAN — accessible only from MGMT zone.
- **Web Application Firewall (ModSecurity / Coraza)** running on the reverse proxy layer.

---

## 🔒 Firewall Security Policy Table

> All rules follow a **Default Deny** posture. Rules are evaluated top-down. Every allowed rule has a documented security justification.

### MGMT Zone (VLAN 10)

| # | Rule Description | Source | Destination | Port | Action | Security Justification |
|---|-----------------|--------|-------------|------|--------|------------------------|
| 1 | Admin HTTPS GUI Access | `10.0.10.5/32` | `10.0.10.1` | `443/TCP` | ✅ ALLOW | Only designated jump-host may access the firewall WebGUI. Prevents lateral admin access. |
| 2 | Admin SSH Access | `10.0.10.5/32` | `10.0.10.1` | `22/TCP` | ✅ ALLOW | Key-based SSH from jump-host only. Password auth disabled. ZTNA principle: least privilege. |
| 3 | Syslog Collection | Any Zone | `10.0.10.20` | `514/UDP` | ✅ ALLOW | Centralized logging mandatory for audit trail and SIEM correlation (ISO 27001 A.12.4). |
| 4 | Block all MGMT egress | MGMT Net | Any | Any | 🚫 BLOCK | MGMT zone has no internet access requirement. Prevents C2 via compromised admin host. |
| 5 | Default Deny + Log | Any | Any | Any | 🚫 BLOCK+LOG | Implicit deny catches all unmatched traffic for audit. |

### PROD Zone (VLAN 20)

| # | Rule Description | Source | Destination | Port | Action | Security Justification |
|---|-----------------|--------|-------------|------|--------|------------------------|
| 1 | Allow HTTPS to Web Tier | PROD Net | PROD Web Alias | `443/TCP` | ✅ ALLOW | mTLS-gated; only known app servers in alias group. Micro-segmentation enforcement. |
| 2 | Allow App → DB Tier | `App_Servers` alias | `DB_Servers` alias | `5432,3306/TCP` | ✅ ALLOW | Explicit tier-to-tier rule. DB ports denied from all other sources (SQL injection surface reduction). |
| 3 | Allow PROD → Internal DNS | PROD Net | `10.0.10.25` | `53/UDP,TCP` | ✅ ALLOW | DNS queries restricted to internal resolver. Prevents DNS exfiltration via public resolvers. |
| 4 | Allow PROD → NTP | PROD Net | `10.0.10.25` | `123/UDP` | ✅ ALLOW | Internal NTP pool only. Certificate validity requires accurate time synchronization. |
| 5 | Block IOT/GUEST → PROD | VLAN30/40 | PROD Net | Any | 🚫 BLOCK+LOG | IoT/Guest devices MUST NOT reach production. Prevents lateral movement from compromised IoT device. |
| 6 | Block PROD → Internet (direct) | PROD Net | `!RFC1918_Alias` | Any | 🚫 BLOCK+LOG | No direct internet access from production. All egress via proxy. Reduces C2 attack surface. |
| 7 | Default Deny + Log | Any | Any | Any | 🚫 BLOCK+LOG | Implicit deny. All unmatched traffic logged for SIEM ingestion. |

### IOT / GUEST Zone (VLAN 30 / 40)

| # | Rule Description | Source | Destination | Port | Action | Security Justification |
|---|-----------------|--------|-------------|------|--------|------------------------|
| 1 | Allow DNS Queries | IOT/GUEST Net | `10.0.10.25` | `53/UDP,TCP` | ✅ ALLOW | Required for device operation. DNSBL active to block malware C2 domains at resolution time. |
| 2 | Allow NTP Sync | IOT/GUEST Net | `10.0.10.25` | `123/UDP` | ✅ ALLOW | Internal NTP relay only. Prevents NTP amplification from public servers. |
| 3 | Allow HTTP/S to WAN | IOT/GUEST Net | `!Known_Malicious_IPs` | `80,443/TCP` | ✅ ALLOW | Internet browsing permitted but blocked to known malicious IP alias (Firehol/Spamhaus). |
| 4 | Block IOT → LAN/PROD | IOT/GUEST Net | `RFC1918_Alias` | Any | 🚫 BLOCK+LOG | IoT devices MUST NOT communicate with any internal network zone. Prevents device-born lateral movement. |
| 5 | Block Inter-Client | IOT/GUEST Net | IOT/GUEST Net | Any | 🚫 BLOCK+LOG | Client Isolation: devices cannot reach each other. Prevents ARP poisoning, rogue DHCP in guest net. |
| 6 | Block to Known Malicious IPs | IOT/GUEST Net | `Known_Malicious_IPs` | Any | 🚫 BLOCK+LOG | Prevents IoT devices from communicating with C2 infrastructure listed in Firehol blocklists. |
| 7 | Default Deny + Log | Any | Any | Any | 🚫 BLOCK+LOG | Any traffic not matching rules above is silently dropped and logged for IDS correlation. |

### DMZ (VLAN 50)

| # | Rule Description | Source | Destination | Port | Action | Security Justification |
|---|-----------------|--------|-------------|------|--------|------------------------|
| 1 | Allow HTTP/S Inbound from WAN | WAN Net | `10.0.50.10` (Reverse Proxy) | `80,443/TCP` | ✅ ALLOW | Public web traffic terminated at reverse proxy (ModSecurity WAF active). No direct app server exposure. |
| 2 | Allow DMZ API → PROD | `10.0.50.10` | `DMZ_ALLOWED_PROD_PORTS` alias | `8080,8443/TCP` | ✅ ALLOW | Strict-allow API calls from DMZ to PROD backend. Alias limits destination scope — no broad PROD access. |
| 3 | Allow DMZ → Internal DNS | DMZ Net | `10.0.10.25` | `53/UDP` | ✅ ALLOW | Internal DNS for service discovery. Queries logged for DNS threat analytics. |
| 4 | Block WAN SSH to DMZ | WAN | DMZ Net | `22/TCP` | 🚫 BLOCK+LOG | SSH management of DMZ hosts is MGMT-zone-only. Internet-exposed SSH is forbidden. |
| 5 | Hairpin NAT Reflection | LAN/PROD Net | Public FW IP | `80,443/TCP` | NAT | Allows internal clients to reach DMZ services via public FQDN (Reflection NAT on pure NAT mode). |
| 6 | Default Deny + Log | Any | Any | Any | 🚫 BLOCK+LOG | Principle of least privilege — deny everything not explicitly permitted. |

---

## 🔍 Suricata IDS/IPS — WAN Interface Monitoring

Suricata operates in **Inline IPS mode** on the WAN interface. Rule sets active:

| Rule Set | Source | Update Frequency |
|----------|--------|-----------------|
| Emerging Threats Open | ET Community | Daily |
| ET Pro (recommended) | Proofpoint | Daily |
| Abuse.ch SSLBL | Abuse.ch | 6-hourly |
| Firehol Level 1-3 | Firehol | Daily |
| Snort Community Rules | Cisco Talos | Daily |

All Suricata alerts are forwarded to the central syslog server (`10.0.10.20`) via **EVE JSON** format for SIEM integration (Graylog / Elastic SIEM).

---

## 📊 Stateful Packet Inspection (SPI) Flow Diagram

See [DIAGRAMS.md](./DIAGRAMS.md) for the full Mermaid.js visualization of the packet inspection path from IOT VLAN through Suricata to WAN routing or Default Deny drop.

---

## 📂 Repository Structure

```
├── README.md                   # Network design, architecture, firewall policy table
├── AUDIT.md                    # Security audit — weakpoints & remediations
├── HARDENING.md                # 10-point enterprise hardening checklist
├── DIAGRAMS.md                 # Mermaid.js SPI flow diagram
├── configuration_logic.md      # XML config logic: aliases, traffic shaping, WireGuard
├── LAB_BUILD.sh                # Interactive Proxmox/ESXi deployment script
├── configs/
│   ├── pfsense-base.xml        # Base pfSense XML config template
│   └── opnsense-base.xml       # Base OPNsense XML config template
└── LICENSE
```

---

## 🔗 Related Documentation

- [Configuration Logic](./configuration_logic.md) — XML alias rules, FQ-CoDel, WireGuard PSK
- [Hardening Checklist](./HARDENING.md) — Enterprise-grade hardening steps
- [Security Audit](./AUDIT.md) — Identified weakpoints and remediations
- [Lab Build Script](./LAB_BUILD.sh) — Automated Proxmox/ESXi setup guide

---

*Built to 2026 enterprise security standards — SASE, ZTNA, Micro-segmentation, mTLS, Zero-Trust.*
