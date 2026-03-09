# Network Diagrams — Virtualized Enterprise Security Lab

> **Visualization Standard:** Mermaid.js · 2026 ZTNA / SASE Architecture  
> **Platform:** pfSense / OPNsense · Proxmox / ESXi

---

## Diagram 1 — Stateful Packet Inspection (SPI) Flow

### Overview

This diagram visualizes the **complete packet inspection lifecycle** for a packet originating from the **IOT VLAN (VLAN 30)**. The flow demonstrates every decision gate the packet must pass through — from initial ingress on the IOT interface, through Suricata IDS/IPS analysis, through firewall rule chain evaluation, to either being routed to the WAN or dropped by the **Default Deny** rule.

This represents the core security enforcement path of a Zero-Trust, micro-segmented network architecture with Stateful Packet Inspection active at every boundary.

---

### Mermaid.js — SPI Flow Diagram

```mermaid
flowchart TD
    %% ── Styling ──────────────────────────────────────────────────
    classDef iotNode fill:#e67e22,stroke:#d35400,color:#fff,font-weight:bold
    classDef fwNode fill:#2c3e50,stroke:#1a252f,color:#fff,font-weight:bold
    classDef idsNode fill:#8e44ad,stroke:#6c3483,color:#fff,font-weight:bold
    classDef permitNode fill:#27ae60,stroke:#1e8449,color:#fff,font-weight:bold
    classDef denyNode fill:#c0392b,stroke:#922b21,color:#fff,font-weight:bold
    classDef wanNode fill:#2980b9,stroke:#1f618d,color:#fff,font-weight:bold
    classDef logNode fill:#7f8c8d,stroke:#5d6d7e,color:#fff
    classDef aliasNode fill:#f39c12,stroke:#d68910,color:#000,font-weight:bold

    %% ── Packet Origin ────────────────────────────────────────────
    A([🌐 IOT Device\nVLAN 30 — 10.0.30.x]):::iotNode

    %% ── Ingress Interface ────────────────────────────────────────
    B[["📨 Packet Arrives\nIOT VLAN Interface\n(opt3 / vlan30)"]]:::fwNode

    %% ── Anti-Spoofing Check ──────────────────────────────────────
    C{Anti-Spoofing\nCheck\n— Source IP in\n10.0.30.0/24?}:::fwNode
    C_DROP([🚫 DROP + LOG\nSpoofed Packet\nMITRE T1562]):::denyNode

    %% ── Known Malicious IP Alias ─────────────────────────────────
    D{Alias Check:\nKnown_Malicious_IPs\nFirehol L1 +\nSpamhaus DROP/EDROP}:::aliasNode
    D_DROP([🚫 BLOCK + LOG\nDest: Known Malicious IP\nSIEM Alert: HIGH]):::denyNode

    %% ── pfBlockerNG DNSBL ────────────────────────────────────────
    E{pfBlockerNG\nDNSBL\n— Is dest domain\nblocked?}:::aliasNode
    E_DROP([🚫 NXDOMAIN\nDNS Block\nSIEM Alert: MEDIUM]):::denyNode

    %% ── Suricata IDS/IPS Engine ──────────────────────────────────
    F[["🔬 SURICATA IDS/IPS\nInline Mode — Packet Analysis\n━━━━━━━━━━━━━━━\n▸ et/iot ruleset active\n▸ ET Open signatures\n▸ JA3 TLS fingerprinting\n▸ Abuse.ch SSLBL\n▸ Protocol anomaly detection\n▸ Stateful connection tracking"]]:::idsNode

    %% ── Suricata Decision ────────────────────────────────────────
    G{Suricata\nVerdict}:::idsNode
    G_ALERT([⚠️ ALERT + EVE JSON\nSIEM Ingestion\nRule matched — logged\nPacket continues if IDS mode]):::logNode
    G_DROP([🚫 SURICATA DROP\nInline IPS mode\nActive block\nSIEM: CRITICAL Alert]):::denyNode

    %% ── Stateful Connection Table ────────────────────────────────
    H{Stateful Packet\nInspection\n— Existing connection\nin state table?}:::fwNode
    H_PASS([✅ PASS\nEstablished/Related\nConntrack match]):::permitNode

    %% ── Firewall Rule Chain (IOT Interface) ──────────────────────
    I[["📋 Firewall Rule Chain\nIOT Interface (opt3)\n━━━━━━━━━━━━━━━\nRule 1: Allow DNS → 10.0.10.25:53\nRule 2: Allow NTP → 10.0.10.25:123\nRule 3: Allow HTTP/S → WAN (not malicious)\nRule 4: Block IOT → RFC1918 (LAN/PROD/MGMT)\nRule 5: Block IOT ↔ IOT (Client Isolation)\nRule 6: Block → Known_Malicious_IPs\nRule ∞: DEFAULT DENY + LOG"]]:::fwNode

    %% ── Rule Evaluation Outcomes ─────────────────────────────────
    J{Rule\nMatched?}:::fwNode

    %% ── Permit Rules ─────────────────────────────────────────────
    K_DNS([✅ PERMIT\nDNS Query\n53/UDP → Internal Resolver]):::permitNode
    K_NTP([✅ PERMIT\nNTP Sync\n123/UDP → Internal NTP]):::permitNode
    K_WEB([✅ PERMIT\nHTTP/S to WAN\n80,443/TCP]):::permitNode

    %% ── Block Rules ──────────────────────────────────────────────
    L_LAN([🚫 BLOCK + LOG\nIOT → LAN/PROD/MGMT\nMicro-seg enforcement]):::denyNode
    L_ISOL([🚫 BLOCK + LOG\nClient Isolation\nIOT ↔ IOT denied]):::denyNode
    L_DEFAULT([🚫 DEFAULT DENY\nAll other traffic\n+ LOG to SIEM]):::denyNode

    %% ── NAT / Routing ────────────────────────────────────────────
    M[["🔄 NAT / Routing\nOutbound NAT\n— Masquerade to WAN IP\n— Source port randomization"]]:::fwNode

    %% ── WAN Egress ───────────────────────────────────────────────
    N([🌍 WAN EGRESS\nInternet-bound\nTraffic Forwarded]):::wanNode

    %% ── Syslog / SIEM ────────────────────────────────────────────
    SIEM([["📊 SIEM / Syslog\n10.0.10.20\nGraylog/Elastic/Wazuh\n— All block events\n— Suricata EVE JSON\n— Connection metadata"]]}):::logNode

    %% ── Flow Connections ─────────────────────────────────────────
    A --> B
    B --> C
    C -- "❌ FAIL" --> C_DROP
    C -- "✅ PASS" --> D
    D -- "❌ Dest in blocklist" --> D_DROP
    D -- "✅ Clean dest" --> E
    E -- "❌ Domain blocked" --> E_DROP
    E -- "✅ Domain clean" --> F
    F --> G
    G -- "🚨 Signature Match\nIPS Mode" --> G_DROP
    G -- "⚠️ Signature Match\nIDS Mode only" --> G_ALERT
    G_ALERT --> H
    G -- "✅ No match" --> H
    H -- "✅ Known session" --> H_PASS
    H_PASS --> M
    H -- "❌ New connection" --> I
    I --> J
    J -- "Rule 1: DNS" --> K_DNS
    J -- "Rule 2: NTP" --> K_NTP
    J -- "Rule 3: HTTP/S" --> K_WEB
    J -- "Rule 4: →LAN/PROD" --> L_LAN
    J -- "Rule 5: →IOT Client" --> L_ISOL
    J -- "Rule ∞: No match" --> L_DEFAULT
    K_DNS --> M
    K_NTP --> M
    K_WEB --> M
    M --> N

    %% ── Logging connections ──────────────────────────────────────
    C_DROP -.->|"syslog"| SIEM
    D_DROP -.->|"syslog"| SIEM
    E_DROP -.->|"syslog"| SIEM
    G_DROP -.->|"EVE JSON"| SIEM
    G_ALERT -.->|"EVE JSON"| SIEM
    L_LAN -.->|"syslog"| SIEM
    L_ISOL -.->|"syslog"| SIEM
    L_DEFAULT -.->|"syslog"| SIEM
```

---

### Flow Description — Step by Step

| Step | Gate | Pass Condition | Fail Action |
|------|------|---------------|-------------|
| 1 | **Anti-Spoofing** | Source IP must be in `10.0.30.0/24` | DROP + LOG (spoofed packet) |
| 2 | **Known_Malicious_IPs Alias** | Destination not in Firehol/Spamhaus blocklist | BLOCK + LOG → SIEM HIGH alert |
| 3 | **pfBlockerNG DNSBL** | Destination domain not blocked by DNSBL | NXDOMAIN returned → SIEM MEDIUM alert |
| 4 | **Suricata IDS/IPS Engine** | Packet matches no ET/IoT/JA3/SSLBL signature | DROP (IPS mode) or ALERT + continue (IDS mode) |
| 5 | **Stateful Connection Table** | Is this packet part of a known, established session? | If yes → fast-path PASS; if no → rule chain |
| 6 | **Firewall Rule Chain** | Match an explicit ALLOW rule | Block rule or DEFAULT DENY + LOG |
| 7 | **NAT / Routing** | Outbound NAT masquerade applied | Forward to WAN egress |

---

## Diagram 2 — 4-Zone Network Topology

```mermaid
graph TB
    subgraph WAN["🌐 WAN / Internet"]
        ISP[Upstream ISP]
    end

    subgraph FW["🛡️ pfSense / OPNsense Firewall\n(Proxmox VM / ESXi Guest)"]
        SURICATA["🔬 Suricata IDS/IPS\nWAN Interface — Inline Mode"]
        PFBLOCKER["🚫 pfBlockerNG\nDNSBL + IP Lists"]
        NAT["🔄 NAT Engine\nHairpin + Outbound NAT"]
        RULES["📋 Rule Chain\nDefault Deny + VLAN Rules"]
    end

    subgraph MGMT["🔐 MGMT Zone — VLAN 10\n10.0.10.0/28"]
        JUMPHOST["💻 Admin Jump-Host\n10.0.10.5"]
        SYSLOG["📊 Syslog/SIEM\n10.0.10.20"]
        DNS_SRV["🌐 Internal DNS/NTP\n10.0.10.25"]
        PKI["🔑 SPIFFE/Tornjak CA\n10.0.10.30"]
    end

    subgraph PROD["⚙️ PROD Zone — VLAN 20\n10.0.20.0/24"]
        WEB["Web Tier\nmTLS enforced"]
        APP["App Tier\nmTLS enforced"]
        DB["DB Tier\nmTLS enforced"]
    end

    subgraph IOT["📡 IOT — VLAN 30 / Guest — VLAN 40\n10.0.30.0/24 / 10.0.40.0/24"]
        IOT_DEV["📱 IoT Devices\nClient Isolated"]
        GUEST_DEV["💻 Guest BYOD\nClient Isolated"]
    end

    subgraph DMZ["🌍 DMZ — VLAN 50\n10.0.50.0/24"]
        REVPROXY["🔀 NGINX Reverse Proxy\n+ ModSecurity WAF\n10.0.50.10"]
    end

    ISP <--> SURICATA
    SURICATA --> PFBLOCKER
    PFBLOCKER --> NAT
    NAT --> RULES

    RULES -->|"Explicit allow\nMGMT only"| MGMT
    RULES -->|"mTLS + micro-seg"| PROD
    RULES -->|"DNS+NTP+HTTP/S\nClient Isolated"| IOT
    RULES -->|"80,443 inbound\nHairpin NAT"| DMZ

    WEB --> APP --> DB
    REVPROXY -->|"API-only\nstrict alias"| APP
    JUMPHOST -->|"SSH key + TOTP"| FW
```

---

*Diagrams generated using Mermaid.js. Render in GitHub README, GitLab, Notion, or any Mermaid-compatible viewer.*
