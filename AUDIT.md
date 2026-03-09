# Security Audit Report

> **Lab:** Virtualized Enterprise Security Lab (pfSense/OPNsense)  
> **Audit Standard:** NIST SP 800-53 Rev 5 · CIS Controls v8 · ISO/IEC 27001:2022  
> **Audit Date:** March 2026  
> **Classification:** INTERNAL — SENSITIVE  
> **Auditor Role:** Lead Network Security Engineer

---

## Executive Summary

This audit evaluates the security posture of the Virtualized Enterprise Security Lab's pfSense/OPNsense-based 4-zone micro-segmented architecture. The configuration demonstrates a strong Zero-Trust baseline with defense-in-depth layering; however, three **Potential Weakpoints** were identified that represent operational risk if left unmitigated. Each finding is accompanied by detailed remediation steps, implementation priority, and relevant compliance mapping.

**Overall Risk Rating: 🟡 MEDIUM** — No critical weakpoints. Three medium-severity findings require remediation within 30–90 days.

---

## Audit Scope

| Component | In Scope |
|-----------|----------|
| Firewall Rule Chains (MGMT, PROD, IOT/GUEST, DMZ) | ✅ |
| Suricata IDS/IPS Configuration | ✅ |
| NAT / Hairpin NAT Configuration | ✅ |
| WireGuard Site-to-Site VPN | ✅ |
| pfBlockerNG / DNSBL Configuration | ✅ |
| Traffic Shaping (FQ-CoDel) | ✅ |
| Certificate / PKI Infrastructure | ✅ |
| Physical / Hypervisor Layer | ❌ Out of Scope |

---

## Finding 1 — SSL/TLS Inspection (DPI) Processing Overhead

### Severity: 🟡 MEDIUM

### Description

The current architecture routes all PROD zone HTTPS traffic through the firewall without **Deep Packet Inspection (DPI) / SSL Inspection** being applied. This is intentional to avoid the significant CPU overhead associated with SSL/TLS termination and re-encryption at the firewall level — however, this creates a **blind spot** in the inspection chain.

**Specific Risk:** Encrypted malware C2 callbacks, data exfiltration payloads, and ransomware communications can transit through the PROD zone unchallenged by Suricata, as the IDS operates on ciphertext and cannot inspect the application payload without key material.

**In SASE/ZTNA terminology:** The absence of SSL Inspection creates a gap in the **cloud-native security service edge** inspection posture — all encrypted East-West traffic between application tiers is opaque to the IDS engine.

### Evidence

- Suricata alert rules for PROD zone are limited to IP/port-level detection.
- No certificate pinning or TLS interception proxy is deployed in-path.
- MITRE ATT&CK: `T1071.001` — Application Layer Protocol: Web Protocols (C2 over HTTPS).

### Remediation

**Option A (Recommended) — Selective TLS Inspection via Squid + SquidGuard:**

```bash
# Deploy Squid as a TLS-intercepting forward proxy for PROD zone egress only
# pfSense: System > Package Manager > Install 'squid' + 'squidguard'

# Step 1: Generate a local CA certificate for SSL bump
easyrsa init-pki
easyrsa build-ca nopass
# Import CA into pfSense WebGUI: Services > Squid Proxy > SSL MiTM

# Step 2: Enable SSL Bump for PROD zone egress only (not MGMT/IOT)
# Squid config (Services > Squid > SSL):
# ssl_bump server-first all
# ssl_bump bump step3 all
# Distribute CA cert to all PROD zone endpoints via GPO/MDM
```

**Option B — East-West mTLS with Suricata Rule Optimization:**

- Enforce **mTLS** for all PROD-internal service communication (SPIFFE/Tornjak PKI).
- Configure Suricata JA3/JA3S fingerprinting rules to detect known malware TLS signatures without decryption.
- Enable `ja3.rules` from Emerging Threats ruleset.

**Option C — eBPF-based Endpoint Telemetry (Modern SASE Pattern):**

- Deploy **Elastic Agent** or **Zeek** sensors on PROD hosts for host-level encrypted traffic analytics.
- Use flow metadata (SNI, certificate issuer, connection timing) for anomaly detection without decryption.

### Compliance Mapping

| Standard | Control |
|----------|---------|
| CIS Controls v8 | Control 13.8 — Manage Network Infrastructure |
| NIST SP 800-53 | SI-4 — System Monitoring |
| ISO 27001:2022 | A.8.16 — Monitoring Activities |

### Implementation Priority: **30 days**

---

## Finding 2 — PSK Key Management — Single Point of Failure in WireGuard Rotation

### Severity: 🟡 MEDIUM

### Description

The WireGuard site-to-site PSK rotation procedure documented in `configuration_logic.md` relies on a **manual coordination step** between Site A (HQ) and Site B (Branch). During the rotation window, there exists a critical timing gap:

1. Site A applies the new PSK → Tunnel drops immediately.
2. Site B applies the new PSK → Tunnel re-establishes.

During this gap (potentially minutes if manual), **the VPN tunnel is down**, which if it carries critical production traffic (management plane, inter-site replication) creates an availability risk. Additionally, if the new PSK is transmitted insecurely during the coordination step (e.g., via email or chat), it represents a **key compromise risk**.

**ZTNA Impact:** The WireGuard PSK functions as the quantum-resistance layer per RFC 8784. If PSK rotation is inconsistent or the key is compromised, the quantum-resistance property is voided for that tunnel.

### Evidence

- `configuration_logic.md` Section 3.5: Rotation script contains manual coordination step.
- No automated atomic key distribution mechanism documented.
- MITRE ATT&CK: `T1552.004` — Unsecured Credentials: Private Keys.

### Remediation

**Step 1 — Deploy HashiCorp Vault (OSS) for Centralized PSK Management:**

```bash
# Both firewalls authenticate to Vault via AppRole or TLS client cert
# Vault manages PSK lifecycle with automated rotation

# Vault policy for WireGuard PSK
vault policy write wireguard-psk - <<EOF
path "secret/data/wireguard/psk/site_a_to_b" {
  capabilities = ["read"]
}
EOF

# Scheduled rotation via Vault Dynamic Secrets + Nomad job / cron
vault kv put secret/wireguard/psk/site_a_to_b \
  psk="$(wg genpsk)" \
  rotated_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
```

**Step 2 — Atomic PSK Push via Ansible:**

```yaml
# wireguard_psk_rotate.yml
- name: Atomic WireGuard PSK Rotation
  hosts: [pfsense_site_a, pfsense_site_b]
  strategy: free       # Run on both sites in parallel
  tasks:
    - name: Fetch new PSK from Vault
      community.hashi_vault.vault_kv2_get:
        path: secret/wireguard/psk/site_a_to_b
      register: vault_psk

    - name: Apply PSK via pfSense API
      uri:
        url: "https://{{ inventory_hostname }}/api/v1/vpn/wireguard/peer"
        method: PUT
        body_format: json
        body:
          presharedkey: "{{ vault_psk.secret.psk }}"
      # Deploy to both sites simultaneously → minimize tunnel downtime to <1s
```

**Step 3 — Key Transmission Security:**
- Never transmit PSKs via email, chat, or ticketing systems.
- All key material stored encrypted at rest in Vault (AES-256-GCM).
- Enable Vault audit log for all PSK access events.

### Compliance Mapping

| Standard | Control |
|----------|---------|
| NIST SP 800-57 | Key Management Recommendations — Rotation Frequency |
| CIS Controls v8 | Control 3.11 — Encrypt Sensitive Data at Rest |
| ISO 27001:2022 | A.8.24 — Use of Cryptography |

### Implementation Priority: **60 days**

---

## Finding 3 — Suricata IDS Signature Lag — Zero-Day Window Exposure

### Severity: 🟡 MEDIUM

### Description

The lab's Suricata IDS relies on **signature-based detection** (Emerging Threats, Snort/Talos rules). Signature updates occur daily, creating a **24-hour window of zero-day exposure** for novel attack patterns. During this window:

- New CVE exploits with active public PoCs may not trigger any Suricata alert.
- The **IOT/GUEST zone** is particularly vulnerable, as IoT device firmware rarely receives patches, making them persistent zero-day targets.
- Adversarial ML-generated payloads specifically designed to evade known signatures are undetectable.

**SASE Context:** A mature **Security Service Edge (SSE)** posture requires **behavioral-based anomaly detection** supplementing signature IDS. Signature-only IDS is considered insufficient for 2026 enterprise threat landscapes.

### Evidence

- Rule update schedule: Daily (24h gap).
- No anomaly-based or ML-based detection layer deployed.
- MITRE ATT&CK: `T1190` — Exploit Public-Facing Application; `T1203` — Exploitation for Client Execution.

### Remediation

**Option A — Enable Suricata Anomaly Detection Engine:**

```yaml
# suricata.yaml — Enable anomaly detection
anomaly:
  enabled: yes
  types:
    # Detect protocol anomalies (malformed packets, unexpected states)
    decode: yes
    # Detect stream anomalies (out-of-order, invalid checksums)
    stream: yes
    # TLS anomaly detection (BEAST, POODLE, certificate anomalies)
    tls: yes

# Enable app-layer anomaly detection
app-layer:
  protocols:
    tls:
      enabled: yes
      detection-ports:
        dp: 443
    http:
      enabled: yes
      anomaly-detection: yes
```

**Option B — Integrate Zeek (Bro) Network Security Monitor:**

```bash
# Zeek provides protocol-semantic behavioral analysis complementing Suricata signatures
# Deploy Zeek on a dedicated VM with SPAN port / traffic mirror from pfSense

# Key Zeek scripts for behavioral detection:
# - conn.log: Full connection metadata for anomaly detection
# - notice.log: Behavioral pattern alerts
# - intel.log: Threat intelligence IOC matching

# Enable Suricata EVE + Zeek log shipping to SIEM for correlation
```

**Option C — pfSense + Rapid7 InsightIDR (SIEM/UEBA):**

- Ship Suricata EVE JSON + pfSense firewall logs to a UEBA-capable SIEM.
- Enable **User and Entity Behavioral Analytics (UEBA)** to detect anomalies in connection baselines.
- Alert on: unusual IOT device communication patterns, new outbound destinations, protocol anomalies.

**Immediate Mitigation (Short-Term):**

- Increase Suricata rule update frequency from daily to **every 6 hours**.
- Enable `update.rules` cron in `pfSense > Services > Suricata > Update`.
- Subscribe to **Proofpoint Emerging Threats Pro** (paid feed with faster update cadence).

### Compliance Mapping

| Standard | Control |
|----------|---------|
| NIST SP 800-53 | SI-3 — Malicious Code Protection; SI-4 — System Monitoring |
| CIS Controls v8 | Control 13.7 — Deploy a Host-Based Intrusion Detection System |
| ISO 27001:2022 | A.8.7 — Protection Against Malware |

### Implementation Priority: **90 days**

---

## Audit Summary Table

| # | Finding | Severity | Priority | Effort |
|---|---------|----------|----------|--------|
| 1 | SSL/TLS Inspection Blind Spot (DPI overhead tradeoff) | 🟡 Medium | 30 days | Medium |
| 2 | WireGuard PSK Rotation — Manual Coordination Risk | 🟡 Medium | 60 days | Medium |
| 3 | Suricata Signature-Only IDS — Zero-Day Window | 🟡 Medium | 90 days | High |

---

## Positive Findings (Controls Operating Effectively)

✅ **Default Deny posture** correctly implemented on all zones — no implicit permit rules.  
✅ **Client Isolation** enforced at both AP and firewall layer on IOT/GUEST zones.  
✅ **pfBlockerNG DNSBL** active — blocks malware C2 domains before IP-level connectivity.  
✅ **mTLS enforcement** on PROD zone — certificate-based East-West service identity (SPIFFE/SVID).  
✅ **Anti-spoofing** enabled on all VLAN interfaces — RFC 1918 bogon filtering active on WAN.  
✅ **Centralized syslog** shipping to SOC — all block/drop rules generate SIEM-consumable events.  
✅ **Hairpin NAT** correctly configured — no internal DNS split required for DMZ service access.  
✅ **WireGuard PSK** provides quantum-resistance layer on site-to-site tunnel per RFC 8784.  

---

*Audit report generated per NIST SP 800-53 Rev 5, CIS Controls v8, and ISO/IEC 27001:2022 frameworks. All findings reflect 2026 enterprise security standards (SASE, ZTNA, Micro-segmentation).*
