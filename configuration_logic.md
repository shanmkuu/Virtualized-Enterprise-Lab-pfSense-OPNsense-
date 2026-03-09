# Configuration Logic — pfSense / OPNsense XML Structure

> **Standard:** 2026 · Zero-Trust · SASE-aligned · Micro-segmentation  
> This document explains the underlying XML configuration logic for key security constructs within the pfSense/OPNsense firewall platform.

---

## 1. Alias-Based Firewall Rules — Threat Intelligence Integration

### 1.1 Concept

pfSense and OPNsense manage complex rule targets through **aliases** — named objects that resolve to IP addresses, networks, ports, or URLs. Alias-based rules allow a single firewall rule to reference a dynamically updated blocklist, eliminating the need to modify individual rules each time the threat intelligence feed updates.

This lab uses aliases sourced from **Firehol** (Level 1–3) and **Spamhaus DROP/EDROP** lists for the `Known_Malicious_IPs` alias, applied to all inter-zone and WAN ingress/egress rules.

---

### 1.2 XML Structure — `Known_Malicious_IPs` Alias (pfSense)

```xml
<!-- Located in: /cf/conf/config.xml → <aliases> section -->
<aliases>
  <!-- ================================================================
       Alias: Known_Malicious_IPs
       Type:  URL Table (auto-refreshed)
       Sources: Firehol Level 1 + Spamhaus DROP + Spamhaus EDROP
       Refresh: Every 24 hours (86400 seconds)
       ================================================================ -->
  <alias>
    <name>Known_Malicious_IPs</name>
    <type>urltable</type>
    <descr>Threat Intel: Firehol L1 + Spamhaus DROP/EDROP blocklists</descr>

    <!-- Primary: Firehol Level 1 (absolute minimum — universally bad IPs) -->
    <url>https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset</url>

    <!-- Secondary: Spamhaus DROP (Do-Not-Route Or Peer) -->
    <!-- Note: In pfSense, multiple URL entries use separate alias entries 
         merged via an alias-of-aliases pattern (see Known_Malicious_IPs_Full) -->
    <updatefreq>1</updatefreq>   <!-- Update frequency in days -->
  </alias>

  <alias>
    <name>Spamhaus_DROP</name>
    <type>urltable</type>
    <descr>Spamhaus DROP — hijacked/leased IP space used for criminal activity</descr>
    <url>https://www.spamhaus.org/drop/drop.txt</url>
    <updatefreq>1</updatefreq>
  </alias>

  <alias>
    <name>Spamhaus_EDROP</name>
    <type>urltable</type>
    <descr>Spamhaus EDROP — extended blocklist for delegated hijacked netblocks</descr>
    <url>https://www.spamhaus.org/drop/edrop.txt</url>
    <updatefreq>1</updatefreq>
  </alias>

  <!-- Aggregate alias — combines all threat intel sources into one ruleset reference -->
  <alias>
    <name>Known_Malicious_IPs_Full</name>
    <type>host</type>
    <descr>AGGREGATE: All threat intelligence feeds combined for firewall rule reference</descr>
    <!-- References individual aliases — pfSense resolves nested aliases at rule evaluation -->
    <address>Known_Malicious_IPs Spamhaus_DROP Spamhaus_EDROP</address>
    <detail>Firehol L1||Spamhaus DROP||Spamhaus EDROP</detail>
  </alias>

  <!-- RFC 1918 Private Address Space (used as destination negation in rules) -->
  <alias>
    <name>RFC1918_Private</name>
    <type>network</type>
    <descr>All private IPv4 address space per RFC 1918</descr>
    <address>10.0.0.0/8 172.16.0.0/12 192.168.0.0/16</address>
    <detail>Class A Private||Class B Private||Class C Private</detail>
  </alias>
</aliases>
```

### 1.3 Firewall Rule Referencing the Alias (XML)

```xml
<!-- Located in: <filter> → <rule> blocks -->
<rule>
  <type>block</type>
  <interface>opt3</interface>   <!-- IOT VLAN interface -->
  <ipprotocol>inet</ipprotocol>
  <protocol>any</protocol>
  <source>
    <network>opt3</network>     <!-- Source: entire IOT VLAN -->
  </source>
  <destination>
    <!-- Reference to aggregate threat intel alias -->
    <address>Known_Malicious_IPs_Full</address>
    <not>0</not>                <!-- 0 = match this alias (not negated) -->
  </destination>
  <descr>BLOCK: IOT to Known Malicious IPs (Firehol/Spamhaus)</descr>
  <log>1</log>                  <!-- Log all hits for SIEM correlation -->
</rule>

<!-- Ingress WAN block — deny inbound from known malicious IPs before SPI inspection -->
<rule>
  <type>block</type>
  <interface>wan</interface>
  <ipprotocol>inet</ipprotocol>
  <protocol>any</protocol>
  <source>
    <address>Known_Malicious_IPs_Full</address>
  </source>
  <destination>
    <any/>
  </destination>
  <descr>BLOCK INBOUND: Known Malicious IPs — Pre-SPI drop at WAN ingress</descr>
  <log>1</log>
</rule>
```

### 1.4 OPNsense Equivalent — `alias.xml` Format

```xml
<!-- OPNsense uses a unified config.xml with slightly different alias key structure -->
<OPNsense>
  <Firewall>
    <Aliases>
      <alias uuid="a1b2c3d4-e5f6-7890-abcd-ef1234567890">
        <enabled>1</enabled>
        <name>Known_Malicious_IPs</name>
        <proto/>
        <counters>1</counters>
        <type>urltable</type>
        <updatefreq>1</updatefreq>
        <content>https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset</content>
        <description>Firehol Level 1 — Absolute Minimum Blocklist</description>
      </alias>
    </Aliases>
  </Firewall>
</OPNsense>
```

> **pfBlockerNG Note:** When pfBlockerNG is active, IP blocklists are managed via the pfBlockerNG UI and automatically generate aliases prefixed with `pfB_`. The same alias-reference-in-rules approach applies.

---

## 2. Traffic Shaping — Bufferbloat Mitigation via FQ-CoDel

### 2.1 Concept

**Bufferbloat** is the accumulation of excessive latency caused by large buffers on network equipment. Under a bulk download, latency-sensitive traffic (VoIP, SSH) suffers from multi-hundred-millisecond delays. 

**FQ-CoDel (Fair Queuing Controlled Delay)** is the 2026 standard mitigation:
- **Fair Queuing (FQ):** Separates flows into independent queues to prevent a single large flow from monopolizing bandwidth.
- **CoDel (Controlled Delay):** Actively manages queue delay — if a packet waits longer than 5ms, CoDel signals TCP to back off via ECN or packet drop.

The result: VoIP and SSH flows are never stuck behind a multi-MB TCP bulk transfer.

### 2.2 Priority Hierarchy

```
WAN Uplink (e.g., 100 Mbps)
├── Priority Tier 1 — VOIP_PRIORITY    (min: 5 Mbps,  max: 20 Mbps)
│     └── FQ-CoDel: target=5ms, interval=100ms
├── Priority Tier 2 — INTERACTIVE_SSH  (min: 2 Mbps,  max: 10 Mbps)
│     └── FQ-CoDel: target=5ms, interval=100ms
├── Priority Tier 3 — GENERAL_WEB      (min: 20 Mbps, max: 70 Mbps)
│     └── FQ-CoDel: target=5ms, interval=100ms
└── Priority Tier 4 — BULK_DOWNLOAD    (min: 5 Mbps,  max: 40 Mbps)
      └── FQ-CoDel: target=20ms, interval=200ms  ← Higher delay tolerance
```

### 2.3 XML Structure — pfSense Traffic Shaper (HFSC + FQ-CoDel)

```xml
<!-- Located in: config.xml → <shaper> section -->
<shaper>
  <!-- Root queue on WAN interface -->
  <queue>
    <name>WAN_SHAPER_ROOT</name>
    <interface>wan</interface>
    <scheduler>HFSC</scheduler>
    <bandwidth>100</bandwidth>
    <bandwidthtype>Mb</bandwidthtype>
    <enabled/>
    <default/>
    <qlimit>500</qlimit>

    <!-- ── TIER 1: VoIP / Real-Time ── -->
    <queue>
      <name>VOIP_PRIORITY</name>
      <descr>VoIP, RTP, SIP — Latency Critical</descr>
      <enabled/>

      <!-- HFSC service curve: guaranteed minimum bandwidth + real-time priority -->
      <hfsc-realtsc>
        <m1>0</m1>
        <d>0</d>
        <m2>5</m2>       <!-- Guaranteed 5 Mbps real-time -->
      </hfsc-realtsc>
      <hfsc-upperlsc>
        <m1>0</m1>
        <d>0</d>
        <m2>20</m2>      <!-- Burst ceiling 20 Mbps -->
      </hfsc-upperlsc>

      <!-- FQ-CoDel AQM on this queue -->
      <aqm>fq_codel</aqm>
      <aqmopts>
        <target>5</target>      <!-- 5ms target delay — aggressive for VoIP -->
        <interval>100</interval>  <!-- 100ms measurement window -->
        <quantum>1514</quantum>   <!-- Single MTU packet per round -->
        <flows>1024</flows>       <!-- Number of independent flow queues -->
        <ecn/>                    <!-- Enable ECN marking (avoid dropping when possible) -->
      </aqmopts>
    </queue>

    <!-- ── TIER 2: Interactive / SSH ── -->
    <queue>
      <name>INTERACTIVE_SSH</name>
      <descr>SSH, Telnet, RDP — Interactive low-latency required</descr>
      <enabled/>
      <hfsc-upperlsc>
        <m1>0</m1>
        <d>0</d>
        <m2>10</m2>
      </hfsc-upperlsc>
      <aqm>fq_codel</aqm>
      <aqmopts>
        <target>5</target>
        <interval>100</interval>
        <quantum>1514</quantum>
        <flows>512</flows>
        <ecn/>
      </aqmopts>
    </queue>

    <!-- ── TIER 3: General Web ── -->
    <queue>
      <name>GENERAL_WEB</name>
      <descr>HTTP/S, DNS, NTP — General interactive traffic</descr>
      <enabled/>
      <default/>         <!-- Default queue — unclassified traffic lands here -->
      <hfsc-upperlsc>
        <m1>0</m1>
        <d>0</d>
        <m2>70</m2>
      </hfsc-upperlsc>
      <aqm>fq_codel</aqm>
      <aqmopts>
        <target>5</target>
        <interval>100</interval>
        <quantum>1514</quantum>
        <flows>2048</flows>
        <ecn/>
      </aqmopts>
    </queue>

    <!-- ── TIER 4: Bulk Downloads ── -->
    <queue>
      <name>BULK_DOWNLOAD</name>
      <descr>Large file transfers, backups, OS updates — Best-effort</descr>
      <enabled/>
      <hfsc-upperlsc>
        <m1>0</m1>
        <d>0</d>
        <m2>40</m2>      <!-- Allow bursting but lower priority via HFSC linkshare -->
      </hfsc-upperlsc>
      <hfsc-linkshare>
        <m1>0</m1>
        <d>0</d>
        <m2>5</m2>       <!-- Guaranteed only 5 Mbps under contention -->
      </hfsc-linkshare>
      <aqm>fq_codel</aqm>
      <aqmopts>
        <target>20</target>   <!-- Higher delay tolerance acceptable for bulk -->
        <interval>200</interval>
        <quantum>1514</quantum>
        <flows>256</flows>
        <!-- No ECN for bulk — allow drops to signal TCP backoff faster -->
      </aqmopts>
    </queue>
  </queue>
</shaper>

<!-- Traffic Shaper Classification Rules (floatingrules) -->
<filter>
  <!-- Classify SIP/RTP traffic to VOIP queue -->
  <rule>
    <type>match</type>
    <interface>lan</interface>
    <ipprotocol>inet</ipprotocol>
    <protocol>udp</protocol>
    <source><any/></source>
    <destination>
      <port>5060-5061</port>   <!-- SIP -->
    </destination>
    <dnpipe>VOIP_PRIORITY</dnpipe>
    <pdnpipe>VOIP_PRIORITY</pdnpipe>
    <descr>CLASSIFY: SIP traffic → VOIP_PRIORITY queue</descr>
  </rule>

  <!-- Classify SSH -->
  <rule>
    <type>match</type>
    <interface>lan</interface>
    <protocol>tcp</protocol>
    <source><any/></source>
    <destination><port>22</port></destination>
    <dnpipe>INTERACTIVE_SSH</dnpipe>
    <pdnpipe>INTERACTIVE_SSH</pdnpipe>
    <descr>CLASSIFY: SSH → INTERACTIVE_SSH queue</descr>
  </rule>
</filter>
```

---

## 3. WireGuard Site-to-Site VPN — PSK Configuration with Key Rotation

### 3.1 Concept

WireGuard provides a modern, cryptographically superior VPN tunnel using **Curve25519 ECDH** for key exchange and **ChaCha20-Poly1305** for symmetric encryption. For enterprise environments, an additional **Pre-Shared Key (PSK)** layer is added to provide quantum-resistance via symmetric key hardening (per [RFC 8784](https://tools.ietf.org/html/rfc8784)).

**PSK Rotation** is critical for long-term quantum security. This lab implements a scheduled PSK rotation every **30 days** via a cron job.

### 3.2 Site-to-Site Topology

```
Site A (HQ)                                      Site B (Branch)
pfSense/OPNsense                                 pfSense/OPNsense
10.0.20.0/24 ◄──── WireGuard Tunnel ────► 192.168.20.0/24
WAN: 203.0.113.1                                 WAN: 198.51.100.1
Tunnel IP: 10.99.0.1/30                          Tunnel IP: 10.99.0.2/30
```

### 3.3 XML Structure — pfSense WireGuard Configuration

```xml
<!-- Located in: config.xml → <wireguard> section -->
<wireguard>
  <!-- ═══════════════════════════════
       LOCAL INTERFACE — Site A (HQ)
       ═══════════════════════════════ -->
  <tunnel>
    <enabled>yes</enabled>
    <name>wg0</name>
    <descr>Site-to-Site: HQ to Branch Office</descr>

    <!-- Local WireGuard Listen Port -->
    <listenport>51820</listenport>

    <!-- Local Private Key (generated: wg genkey) -->
    <!-- NEVER commit real keys to source control — use secrets management -->
    <privatekey>SITE_A_PRIVATE_KEY_BASE64==</privatekey>

    <!-- Derived Public Key (for reference / peer config) -->
    <!-- publickey>SITE_A_PUBLIC_KEY_BASE64==</publickey -->

    <!-- Tunnel address on this side -->
    <tunnel-address>
      <address>10.99.0.1</address>
      <mask>30</mask>
    </tunnel-address>

    <!-- ── PEER DEFINITION (Site B) ── -->
    <peers>
      <peer>
        <enabled>yes</enabled>
        <descr>Branch Office — Site B</descr>

        <!-- Site B's WireGuard Public Key -->
        <publickey>SITE_B_PUBLIC_KEY_BASE64==</publickey>

        <!-- Pre-Shared Key (PSK) — Provides quantum-resistance layer
             Generated: wg genpsk
             ROTATION: Regenerate every 30 days via scheduled job
             Store in: HashiCorp Vault / OpenBSD signify secret store -->
        <presharedkey>SHARED_PSK_BASE64_ROTATE_MONTHLY==</presharedkey>

        <!-- Allowed remote routes (split tunnel) -->
        <allowedips>
          <row>
            <address>192.168.20.0</address>
            <mask>24</mask>
          </row>
          <row>
            <!-- Allow the peer's tunnel IP -->
            <address>10.99.0.2</address>
            <mask>32</mask>
          </row>
        </allowedips>

        <!-- Site B's WAN endpoint -->
        <endpoint>198.51.100.1</endpoint>
        <endpointport>51820</endpointport>

        <!-- Keepalive — prevents NAT state timeout on stateful firewalls -->
        <persistentkeepalive>25</persistentkeepalive>
      </peer>
    </peers>
  </tunnel>
</wireguard>
```

### 3.4 OPNsense Equivalent — WireGuard Plugin Config

```xml
<!-- OPNsense: System > WireGuard (via os-wireguard plugin) -->
<OPNsense>
  <wireguard>
    <server version="1.0.0">
      <servers>
        <server uuid="wg-server-uuid-site-a">
          <enabled>1</enabled>
          <name>wg_site_to_site</name>
          <pubkey>SITE_A_PUBLIC_KEY</pubkey>
          <privkey>SITE_A_PRIVATE_KEY</privkey>
          <port>51820</port>
          <tunneladdress>10.99.0.1/30</tunneladdress>
          <disableroutes>0</disableroutes>
          <gateway/>
        </server>
      </servers>
      <clients>
        <client uuid="wg-peer-uuid-site-b">
          <enabled>1</enabled>
          <name>Branch_Site_B</name>
          <pubkey>SITE_B_PUBLIC_KEY</pubkey>
          <psk>SHARED_PSK_BASE64_ROTATE_MONTHLY</psk>
          <tunneladdress>10.99.0.2/32</tunneladdress>
          <allowedips>192.168.20.0/24</allowedips>
          <endpoint>198.51.100.1:51820</endpoint>
          <keepalive>25</keepalive>
          <servers>wg-server-uuid-site-a</servers>
        </client>
      </clients>
    </server>
  </wireguard>
</OPNsense>
```

### 3.5 PSK Rotation — Automated Script Logic

```bash
#!/usr/bin/env bash
# wg_psk_rotate.sh — Automated PSK rotation for WireGuard Site-to-Site
# Schedule: /etc/cron.monthly/wg_psk_rotate
# Requires: wg(8), pfSsh.php or opnsense-configure toolchain

set -euo pipefail

LOG="/var/log/wg_psk_rotation.log"
TIMESTAMP=$(date '+%Y-%m-%dT%H:%M:%SZ')

echo "[${TIMESTAMP}] Starting WireGuard PSK rotation" >> "${LOG}"

# Generate new PSK
NEW_PSK=$(wg genpsk)

# Store securely in local vault or secrets manager
# (Example: HashiCorp Vault KV store)
# vault kv put secret/wireguard/psk site_a_to_b="${NEW_PSK}"

# Apply to pfSense via config XML patch (pfSsh.php)
# Coordinate: BOTH SITES must apply new PSK simultaneously
# In production: use Ansible/Terraform to push to both sites atomically

echo "[${TIMESTAMP}] PSK rotation complete. Coordinate push to Site B." >> "${LOG}"

# Emergency rollback: keep previous PSK for 1h grace period before strict enforcement
```

### 3.6 Security Notes

| Parameter | Value | Rationale |
|-----------|-------|-----------|
| **Key Exchange** | Curve25519 ECDH | Highest performance elliptic curve for key agreement |
| **Cipher** | ChaCha20-Poly1305 | AEAD cipher — faster than AES on non-AES-NI hardware |
| **PSK** | 256-bit symmetric key | Provides quantum-resistance layer per RFC 8784 |
| **PSK Rotation** | Every 30 days | Limits exposure window if PSK is compromised |
| **Listen Port** | `51820/UDP` | Standard WireGuard port — allow on WAN firewall rule |
| **Keepalive** | 25 seconds | Prevents NAT state table expiry on intermediate firewalls |

---

*Document maintained to 2026 standards — ZTNA, SASE, micro-segmentation, mTLS.*
