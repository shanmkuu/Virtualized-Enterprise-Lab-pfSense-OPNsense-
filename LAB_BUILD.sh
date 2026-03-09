#!/usr/bin/env bash
# =============================================================================
# LAB_BUILD.sh — Virtualized Enterprise Security Lab
# Interactive Deployment Guide for Proxmox VE / VMware ESXi
# =============================================================================
# Platform: pfSense / OPNsense (version configurable at runtime)
# Hypervisor: Proxmox VE or VMware ESXi (version configurable at runtime)
# Architecture: 4-Zone ZTNA Micro-segmented (MGMT/PROD/IOT+GUEST/DMZ)
#
# Usage:
#   bash LAB_BUILD.sh                          # fully interactive
#   LAB_NONINTERACTIVE=1 bash LAB_BUILD.sh     # use env-var defaults only
#
# Environment variable overrides (all optional — script will prompt if unset):
#   PLATFORM            proxmox | esxi
#   FW_OS               pfsense | opnsense
#   PFSENSE_VERSION     e.g. 2.7.2
#   OPNSENSE_VERSION    e.g. 24.7
#   PFSENSE_ISO_URL     full URL to pfSense ISO/gz
#   OPNSENSE_ISO_URL    full URL to OPNsense ISO/gz
#   WAN_IP              IP address or "dhcp"
#   WAN_VLAN_ID         VLAN tag for WAN (0 = untagged)
#   MGMT_SUBNET         CIDR for MGMT zone
#   MGMT_VLAN_ID        VLAN tag for MGMT
#   PROD_SUBNET         CIDR for PROD zone
#   PROD_VLAN_ID        VLAN tag for PROD
#   IOT_SUBNET          CIDR for IOT zone
#   IOT_VLAN_ID         VLAN tag for IOT
#   GUEST_SUBNET        CIDR for GUEST zone
#   GUEST_VLAN_ID       VLAN tag for GUEST
#   DMZ_SUBNET          CIDR for DMZ zone
#   DMZ_VLAN_ID         VLAN tag for DMZ
#   ISO_DIR             Local path to store downloaded ISOs
#   PVE_NODE            Proxmox node name (Proxmox only)
#   PVE_WAN_BRIDGE      Proxmox WAN bridge name  (default: vmbr0)
#   PVE_TRUNK_BRIDGE    Proxmox TRUNK bridge name (default: vmbr1)
#   PVE_WAN_NIC         Physical NIC for WAN bridge (default: eth0)
#   PVE_VM_CORES        vCPU count for firewall VM
#   PVE_VM_RAM_GB       RAM in GB for firewall VM
#   PVE_VM_DISK_GB      Disk size in GB for firewall VM
#   ESXI_WAN_VSWITCH    ESXi WAN vSwitch name
#   ESXI_TRUNK_VSWITCH  ESXi TRUNK vSwitch name
#   ESXI_WAN_UPLINK     ESXi physical uplink NIC for WAN vSwitch
#   ESXI_VM_CORES       vCPU count for firewall VM (ESXi)
#   ESXI_VM_RAM_GB      RAM in GB for firewall VM (ESXi)
#   ESXI_VM_DISK_GB     Disk size in GB for firewall VM (ESXi)
#   SYSLOG_IP           Syslog / SIEM receiver IP
#   SYSLOG_PORT         Syslog port (default: 514)
#   WEBGUI_PORT         pfSense/OPNsense WebGUI port (default: 443)
#   ADMIN_JUMP_IP       Admin jump-host IP for WebGUI restrict rule
#   WG_LISTEN_PORT      WireGuard listen port (default: 51820)
#   SURICATA_UPDATE_INTERVAL  Suricata rule update interval in hours (default: 6)
# =============================================================================

set -euo pipefail

# ── Colour codes ──────────────────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
RESET='\033[0m'

# ── Logging helpers ───────────────────────────────────────────────────────────
log_info()   { echo -e "${CYAN}[INFO]${RESET}  $*"; }
log_ok()     { echo -e "${GREEN}[  OK]${RESET}  $*"; }
log_warn()   { echo -e "${YELLOW}[WARN]${RESET}  $*"; }
log_error()  { echo -e "${RED}[FAIL]${RESET}  $*" >&2; }
log_step()   { echo -e "\n${BOLD}${BLUE}━━━ $* ━━━${RESET}\n"; }
log_prompt() { echo -e "${YELLOW}[INPUT]${RESET} $*"; }

# ── Prompt helper: use env var if set, otherwise ask user ────────────────────
# Usage: ask VAR_NAME "Prompt text" "default_value"
ask() {
    local var_name="$1"
    local prompt_text="$2"
    local default_val="$3"
    # If already set by environment, skip the prompt
    if [[ -n "${!var_name+x}" && -n "${!var_name}" ]]; then
        log_info "${var_name} set by environment: ${!var_name}"
        return
    fi
    if [[ "${LAB_NONINTERACTIVE:-0}" == "1" ]]; then
        printf -v "${var_name}" '%s' "${default_val}"
        log_info "Non-interactive: ${var_name}=${default_val}"
        return
    fi
    log_prompt "${prompt_text} [default: ${default_val}]:"
    local input
    read -r input
    printf -v "${var_name}" '%s' "${input:-${default_val}}"
}

# ── Banner ────────────────────────────────────────────────────────────────────
print_banner() {
    echo -e "${BOLD}${BLUE}"
    cat <<'EOF'
╔══════════════════════════════════════════════════════════════════╗
║   Virtualized Enterprise Security Lab — pfSense / OPNsense      ║
║   Interactive Deployment Script — configurable at runtime        ║
║   Architecture: 4-Zone ZTNA · Micro-segmented · SASE-aligned    ║
╚══════════════════════════════════════════════════════════════════╝
EOF
    echo -e "${RESET}"
    echo -e "  Tip: pre-set any variable listed in the header to skip its prompt."
    echo -e "  Example: ${CYAN}PLATFORM=proxmox FW_OS=pfsense bash LAB_BUILD.sh${RESET}\n"
}

# ── Platform selection ────────────────────────────────────────────────────────
select_platform() {
    log_step "STEP 1 — Select Hypervisor Platform"
    if [[ -n "${PLATFORM:-}" ]]; then
        log_info "PLATFORM set by environment: ${PLATFORM}"
    else
        echo "  [1] Proxmox VE"
        echo "  [2] VMware ESXi"
        echo ""
        log_prompt "Enter your choice (1 or 2):"
        read -r PLATFORM_CHOICE
        case "${PLATFORM_CHOICE}" in
            1) PLATFORM="proxmox" ;;
            2) PLATFORM="esxi"    ;;
            *) log_error "Invalid choice. Exiting."; exit 1 ;;
        esac
    fi
    # Validate value
    case "${PLATFORM}" in
        proxmox|esxi) log_ok "Platform: ${PLATFORM}" ;;
        *) log_error "PLATFORM must be 'proxmox' or 'esxi'. Got: ${PLATFORM}"; exit 1 ;;
    esac
}

# ── Firewall OS selection ─────────────────────────────────────────────────────
select_firewall_os() {
    log_step "STEP 2 — Select Firewall Operating System"
    if [[ -n "${FW_OS:-}" ]]; then
        log_info "FW_OS set by environment: ${FW_OS}"
    else
        echo "  [1] pfSense CE"
        echo "  [2] OPNsense"
        echo ""
        log_prompt "Enter your choice (1 or 2):"
        read -r FW_CHOICE
        case "${FW_CHOICE}" in
            1) FW_OS="pfsense"  ;;
            2) FW_OS="opnsense" ;;
            *) log_error "Invalid choice. Exiting."; exit 1 ;;
        esac
    fi

    case "${FW_OS}" in
        pfsense)
            ask PFSENSE_VERSION "pfSense version number" "2.7.2"
            FW_VERSION="${PFSENSE_VERSION}"
            ask PFSENSE_ISO_URL "pfSense ISO download URL" \
                "https://nyifiles.netgate.com/mirror/downloads/pfSense-CE-${FW_VERSION}-RELEASE-amd64.iso.gz"
            FW_ISO_URL="${PFSENSE_ISO_URL}"
            ;;
        opnsense)
            ask OPNSENSE_VERSION "OPNsense version number" "24.7"
            FW_VERSION="${OPNSENSE_VERSION}"
            ask OPNSENSE_ISO_URL "OPNsense ISO download URL" \
                "https://mirror.ams1.nl.leaseweb.net/opnsense/releases/${FW_VERSION}/OPNsense-${FW_VERSION}-dvd-amd64.iso.gz"
            FW_ISO_URL="${OPNSENSE_ISO_URL}"
            ;;
        *) log_error "FW_OS must be 'pfsense' or 'opnsense'. Got: ${FW_OS}"; exit 1 ;;
    esac
    log_ok "Firewall OS: ${FW_OS} ${FW_VERSION}"
    log_ok "ISO URL: ${FW_ISO_URL}"
}

# ── VLAN ID collection ────────────────────────────────────────────────────────
collect_vlan_ids() {
    log_step "STEP 3a — Configure VLAN IDs"
    ask MGMT_VLAN_ID  "VLAN ID for MGMT zone"  "10"
    ask PROD_VLAN_ID  "VLAN ID for PROD zone"  "20"
    ask IOT_VLAN_ID   "VLAN ID for IOT zone"   "30"
    ask GUEST_VLAN_ID "VLAN ID for GUEST zone" "40"
    ask DMZ_VLAN_ID   "VLAN ID for DMZ zone"   "50"
    log_ok "VLAN IDs — MGMT:${MGMT_VLAN_ID}  PROD:${PROD_VLAN_ID}  IOT:${IOT_VLAN_ID}  GUEST:${GUEST_VLAN_ID}  DMZ:${DMZ_VLAN_ID}"
}

# ── Network subnet/IP collection ──────────────────────────────────────────────
collect_network_params() {
    log_step "STEP 3b — Configure Network Parameters"

    ask WAN_IP      "WAN IP address (or 'dhcp')"       "dhcp"
    ask MGMT_SUBNET "MGMT zone subnet (CIDR)"          "10.0.10.0/28"
    ask PROD_SUBNET "PROD zone subnet (CIDR)"          "10.0.20.0/24"
    ask IOT_SUBNET  "IOT zone subnet (CIDR)"           "10.0.30.0/24"
    ask GUEST_SUBNET "GUEST zone subnet (CIDR)"        "10.0.40.0/24"
    ask DMZ_SUBNET  "DMZ zone subnet (CIDR)"           "10.0.50.0/24"

    # Derive gateway IPs automatically (first host in each subnet)
    MGMT_GW="${MGMT_SUBNET%/*}";  MGMT_GW="${MGMT_GW%.*}.$(( ${MGMT_GW##*.} + 0 ))"; MGMT_GW="${MGMT_SUBNET%0/*}1"
    PROD_GW="${PROD_SUBNET%0/*}1"
    IOT_GW="${IOT_SUBNET%0/*}1"
    GUEST_GW="${GUEST_SUBNET%0/*}1"
    DMZ_GW="${DMZ_SUBNET%0/*}1"

    # Syslog / SIEM IP (default: 4th octet .20 in the MGMT prefix)
    MGMT_PREFIX="${MGMT_SUBNET%.*}"
    ask SYSLOG_IP   "Syslog / SIEM receiver IP"        "${MGMT_PREFIX}.20"
    ask SYSLOG_PORT "Syslog port"                      "514"

    # Admin jump-host (default: .5 in MGMT prefix)
    ask ADMIN_JUMP_IP "Admin jump-host IP (for WebGUI/SSH restrict rule)" "${MGMT_PREFIX}.5"

    # WebGUI port
    ask WEBGUI_PORT "Firewall WebGUI HTTPS port"       "443"

    # WireGuard port
    ask WG_LISTEN_PORT "WireGuard listen port"         "51820"

    # Suricata update interval
    ask SURICATA_UPDATE_INTERVAL "Suricata rule update interval (hours)" "6"

    echo ""
    log_ok "Network parameters confirmed:"
    printf "  WAN:   %s\n"   "${WAN_IP}"
    printf "  MGMT:  %s  (VLAN %s)  GW: %s\n"  "${MGMT_SUBNET}"  "${MGMT_VLAN_ID}"  "${MGMT_GW}"
    printf "  PROD:  %s  (VLAN %s)  GW: %s\n"  "${PROD_SUBNET}"  "${PROD_VLAN_ID}"  "${PROD_GW}"
    printf "  IOT:   %s  (VLAN %s)  GW: %s\n"  "${IOT_SUBNET}"   "${IOT_VLAN_ID}"   "${IOT_GW}"
    printf "  GUEST: %s  (VLAN %s)  GW: %s\n"  "${GUEST_SUBNET}" "${GUEST_VLAN_ID}" "${GUEST_GW}"
    printf "  DMZ:   %s  (VLAN %s)  GW: %s\n"  "${DMZ_SUBNET}"   "${DMZ_VLAN_ID}"   "${DMZ_GW}"
    printf "  Syslog:       %s:%s\n"     "${SYSLOG_IP}" "${SYSLOG_PORT}"
    printf "  Admin Jump:   %s\n"        "${ADMIN_JUMP_IP}"
    printf "  WebGUI Port:  %s\n"        "${WEBGUI_PORT}"
    printf "  WireGuard:    UDP/%s\n"    "${WG_LISTEN_PORT}"
    printf "  Suricata upd: every %sh\n" "${SURICATA_UPDATE_INTERVAL}"
}

# ── Proxmox VM specs collection ───────────────────────────────────────────────
collect_proxmox_vm_specs() {
    ask PVE_VM_CORES  "Firewall VM vCPU core count"       "4"
    ask PVE_VM_RAM_GB "Firewall VM RAM (GB)"              "4"
    ask PVE_VM_DISK_GB "Firewall VM disk size (GB)"       "32"
}

# ── ESXi VM specs collection ──────────────────────────────────────────────────
collect_esxi_vm_specs() {
    ask ESXI_VM_CORES   "Firewall VM vCPU core count"    "4"
    ask ESXI_VM_RAM_GB  "Firewall VM RAM (GB)"           "4"
    ask ESXI_VM_DISK_GB "Firewall VM disk size (GB)"     "32"
}

# ── Proxmox virtual switch config ─────────────────────────────────────────────
configure_proxmox_vswitches() {
    log_step "STEP 4 (Proxmox) — Virtual Switch (Bridge) Configuration"

    # Collect Proxmox-specific params
    ask PVE_NODE        "Proxmox node name"                "pve"
    ask PVE_WAN_BRIDGE  "Proxmox WAN Linux bridge name"   "vmbr0"
    ask PVE_TRUNK_BRIDGE "Proxmox TRUNK Linux bridge name" "vmbr1"
    ask PVE_WAN_NIC     "Physical NIC name for WAN bridge (e.g. eth0, ens3, enp3s0)" "eth0"
    collect_proxmox_vm_specs

    local VLAN_LIST="${MGMT_VLAN_ID} ${PROD_VLAN_ID} ${IOT_VLAN_ID} ${GUEST_VLAN_ID} ${DMZ_VLAN_ID}"

    cat <<EOF
${BOLD}Proxmox Network Design:${RESET}
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Node: ${PVE_NODE}

  ${PVE_WAN_BRIDGE}   — WAN bridge      (attached to physical NIC: ${PVE_WAN_NIC})
  ${PVE_TRUNK_BRIDGE} — TRUNK bridge    (carries VLAN tags ${VLAN_LIST} to ${FW_OS})
    ├── VLAN ${MGMT_VLAN_ID}  — MGMT   (${MGMT_SUBNET})
    ├── VLAN ${PROD_VLAN_ID}  — PROD   (${PROD_SUBNET})
    ├── VLAN ${IOT_VLAN_ID}   — IOT    (${IOT_SUBNET})
    ├── VLAN ${GUEST_VLAN_ID} — GUEST  (${GUEST_SUBNET})
    └── VLAN ${DMZ_VLAN_ID}   — DMZ    (${DMZ_SUBNET})

Proxmox ${FW_OS} VM config:
  net0: virtio, bridge=${PVE_WAN_BRIDGE}    (WAN interface)
  net1: virtio, bridge=${PVE_TRUNK_BRIDGE}  (VLAN TRUNK interface)

Proxmox VM recommended specs:
  Cores: ${PVE_VM_CORES} vCPU  (host passthrough recommended)
  RAM:   ${PVE_VM_RAM_GB} GB   (consider ${PVE_VM_RAM_GB} GB minimum for Suricata + pfBlockerNG)
  Disk:  ${PVE_VM_DISK_GB} GB  SSD-backed storage
  BIOS:  SeaBIOS or OVMF (UEFI)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
EOF

    log_prompt "Show /etc/network/interfaces config to create bridges? (y/N):"
    read -r DO_BRIDGES
    if [[ "${DO_BRIDGES,,}" == "y" ]]; then
        log_info "Generating /etc/network/interfaces stanza for node: ${PVE_NODE}"
        cat <<NIC_EOF

${BOLD}Add to /etc/network/interfaces on Proxmox host (${PVE_NODE}):${RESET}

auto ${PVE_WAN_BRIDGE}
iface ${PVE_WAN_BRIDGE} inet manual
    bridge-ports ${PVE_WAN_NIC}
    bridge-stp off
    bridge-fd 0
    # WAN — upstream ISP connection via ${PVE_WAN_NIC}

auto ${PVE_TRUNK_BRIDGE}
iface ${PVE_TRUNK_BRIDGE} inet manual
    bridge-ports none
    bridge-stp off
    bridge-fd 0
    bridge-vlan-aware yes
    bridge-vids ${VLAN_LIST// / }
    # TRUNK — lab VLANs ${VLAN_LIST} (internal only)

NIC_EOF
        log_warn "Apply with: ifreload -a  (or reboot the Proxmox host)"
        log_ok "Bridge stanza generated for ${PVE_NODE}."
    fi
}

# ── ESXi virtual switch config ────────────────────────────────────────────────
configure_esxi_vswitches() {
    log_step "STEP 4 (ESXi) — Virtual Switch (vSwitch) Configuration"

    ask ESXI_WAN_VSWITCH    "ESXi WAN vSwitch name"     "vSwitch0"
    ask ESXI_TRUNK_VSWITCH  "ESXi TRUNK vSwitch name"   "vSwitch1"
    ask ESXI_WAN_UPLINK     "ESXi physical uplink NIC for WAN vSwitch (e.g. vmnic0, vmnic1)" "vmnic0"
    collect_esxi_vm_specs

    cat <<EOF
${BOLD}ESXi Network Design:${RESET}
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  ${ESXI_WAN_VSWITCH}  — WAN vSwitch   (uplink: ${ESXI_WAN_UPLINK} — physical NIC)
              Port Group: "WAN_PG"           VLAN ID: 0 (untagged)

  ${ESXI_TRUNK_VSWITCH} — Lab TRUNK vSwitch (internal, no uplink)
              Port Group: "MGMT_PG"          VLAN ID: ${MGMT_VLAN_ID}
              Port Group: "PROD_PG"          VLAN ID: ${PROD_VLAN_ID}
              Port Group: "IOT_PG"           VLAN ID: ${IOT_VLAN_ID}
              Port Group: "GUEST_PG"         VLAN ID: ${GUEST_VLAN_ID}
              Port Group: "DMZ_PG"           VLAN ID: ${DMZ_VLAN_ID}
              Port Group: "TRUNK_PG"         VLAN ID: 4095 (VGT/all VLANs)

${FW_OS} VM Network Adapters:
  NIC 1: connected to WAN_PG    (${ESXI_WAN_VSWITCH})   → em0/vmx0
  NIC 2: connected to TRUNK_PG  (${ESXI_TRUNK_VSWITCH}) → em1/vmx1 [VLAN 4095]

ESXi VM Spec:
  vCPU: ${ESXI_VM_CORES} cores
  RAM:  ${ESXI_VM_RAM_GB} GB
  Disk: ${ESXI_VM_DISK_GB} GB thin-provisioned
  Guest OS: FreeBSD 13+ (64-bit)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
EOF

    log_prompt "Show ESXi CLI commands to create vSwitches? (y/N):"
    read -r SHOW_CLI
    if [[ "${SHOW_CLI,,}" == "y" ]]; then
        cat <<ESXICLI

${BOLD}ESXi CLI commands (run via SSH on ESXi host):${RESET}

# Create WAN vSwitch
esxcli network vswitch standard add --vswitch-name=${ESXI_WAN_VSWITCH}
esxcli network vswitch standard uplink add --vswitch-name=${ESXI_WAN_VSWITCH} --uplink-name=${ESXI_WAN_UPLINK}
esxcli network vswitch standard portgroup add --vswitch-name=${ESXI_WAN_VSWITCH} --portgroup-name=WAN_PG
esxcli network vswitch standard portgroup set --portgroup-name=WAN_PG --vlan-id=0

# Create TRUNK vSwitch (no uplink — internal only)
esxcli network vswitch standard add --vswitch-name=${ESXI_TRUNK_VSWITCH}

# Create per-VLAN port groups
declare -A VLAN_MAP=([MGMT]=${MGMT_VLAN_ID} [PROD]=${PROD_VLAN_ID} [IOT]=${IOT_VLAN_ID} [GUEST]=${GUEST_VLAN_ID} [DMZ]=${DMZ_VLAN_ID})
for ZONE in MGMT PROD IOT GUEST DMZ; do
  esxcli network vswitch standard portgroup add \\
    --vswitch-name=${ESXI_TRUNK_VSWITCH} \\
    --portgroup-name="\${ZONE}_PG"
  esxcli network vswitch standard portgroup set \\
    --portgroup-name="\${ZONE}_PG" \\
    --vlan-id=\${VLAN_MAP[\$ZONE]}
done

# Create TRUNK port group (VLAN 4095 = all VLANs — for ${FW_OS} VLAN trunk)
esxcli network vswitch standard portgroup add --vswitch-name=${ESXI_TRUNK_VSWITCH} --portgroup-name=TRUNK_PG
esxcli network vswitch standard portgroup set --portgroup-name=TRUNK_PG --vlan-id=4095

ESXICLI
    fi
}

# ── ISO download ──────────────────────────────────────────────────────────────
download_and_prepare_iso() {
    log_step "STEP 5 — Download Firewall OS ISO"

    ask ISO_DIR "ISO download directory" "/tmp/lab_isos"
    mkdir -p "${ISO_DIR}"

    local ISO_FILENAME
    ISO_FILENAME="$(basename "${FW_ISO_URL}")"

    log_info "Downloading ${FW_OS} ${FW_VERSION} ISO..."
    log_info "URL: ${FW_ISO_URL}"
    log_info "Destination: ${ISO_DIR}/${ISO_FILENAME}"
    log_warn "(This may take several minutes depending on your connection)"

    if command -v wget &>/dev/null; then
        wget -c --progress=bar:force -O "${ISO_DIR}/${ISO_FILENAME}" "${FW_ISO_URL}" 2>&1 || \
            log_warn "Download failed — manually download from: ${FW_ISO_URL}"
    elif command -v curl &>/dev/null; then
        curl -L --progress-bar -o "${ISO_DIR}/${ISO_FILENAME}" "${FW_ISO_URL}" || \
            log_warn "Download failed — manually download from: ${FW_ISO_URL}"
    else
        log_warn "Neither wget nor curl found. Manually download:"
        log_warn "  ${FW_ISO_URL}"
        log_warn "  Save to: ${ISO_DIR}/"
        return
    fi

    if [[ "${ISO_FILENAME}" == *.gz ]]; then
        log_info "Decompressing ${ISO_FILENAME}..."
        gunzip -f "${ISO_DIR}/${ISO_FILENAME}" && log_ok "ISO decompressed."
    fi
    log_ok "ISO ready: ${ISO_DIR}/${ISO_FILENAME%.gz}"
}

# ── VLAN interface config reference ──────────────────────────────────────────
print_vlan_config_reference() {
    log_step "STEP 6 — ${FW_OS} VLAN Interface Configuration Reference"

    # Derive DHCP ranges from each /24 (or /28 for MGMT)
    local MGMT_PFX; MGMT_PFX="${MGMT_SUBNET%0/*}"
    local PROD_PFX; PROD_PFX="${PROD_SUBNET%0/*}"
    local IOT_PFX;  IOT_PFX="${IOT_SUBNET%0/*}"
    local GUEST_PFX; GUEST_PFX="${GUEST_SUBNET%0/*}"

    cat <<EOF
${BOLD}After installing ${FW_OS} ${FW_VERSION} in the VM:${RESET}
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

1. Initial interface assignment:
   WAN  → em0  (${PLATFORM} WAN NIC)
   LAN  → em1  (TRUNK NIC — becomes VLAN parent)

2. Interfaces > Assignments > VLANs (parent: em1/vtnet1/vmx1):

   VLAN Tag  Description   Subnet
   ────────  ────────────  ────────────────────────────
   ${MGMT_VLAN_ID}         MGMT          ${MGMT_SUBNET}
   ${PROD_VLAN_ID}         PROD          ${PROD_SUBNET}
   ${IOT_VLAN_ID}          IOT           ${IOT_SUBNET}
   ${GUEST_VLAN_ID}        GUEST         ${GUEST_SUBNET}
   ${DMZ_VLAN_ID}          DMZ           ${DMZ_SUBNET}

3. Assign VLANs as interfaces:
   opt1 → vlan${MGMT_VLAN_ID}  (MGMT)
   opt2 → vlan${PROD_VLAN_ID}  (PROD)
   opt3 → vlan${IOT_VLAN_ID}   (IOT)
   opt4 → vlan${GUEST_VLAN_ID} (GUEST)
   opt5 → vlan${DMZ_VLAN_ID}   (DMZ)

4. Configure interface IPs and DHCP:
   MGMT:  IP ${MGMT_GW}/${MGMT_SUBNET##*/}  — DHCP pool: ${MGMT_PFX}10 – ${MGMT_PFX}14
   PROD:  IP ${PROD_GW}/${PROD_SUBNET##*/}   — DHCP pool: ${PROD_PFX}10 – ${PROD_PFX}200
   IOT:   IP ${IOT_GW}/${IOT_SUBNET##*/}     — DHCP pool: ${IOT_PFX}10  – ${IOT_PFX}200
   GUEST: IP ${GUEST_GW}/${GUEST_SUBNET##*/} — DHCP pool: ${GUEST_PFX}10 – ${GUEST_PFX}200
   DMZ:   IP ${DMZ_GW}/${DMZ_SUBNET##*/}     — Static IPs only (no DHCP in DMZ)

5. WebGUI available at: https://${MGMT_GW}:${WEBGUI_PORT}
   Access restricted to: ${ADMIN_JUMP_IP} (MGMT jump-host)

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
EOF
}

# ── Package installation guide ────────────────────────────────────────────────
print_package_guide() {
    log_step "STEP 7 — Install Required Packages"

    if [[ "${FW_OS}" == "pfsense" ]]; then
        cat <<EOF
${BOLD}pfSense: System > Package Manager > Available Packages${RESET}
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  suricata            IDS/IPS engine (WAN inline IPS mode)
  pfBlockerNG-devel   DNSBL + IP reputation (auto-updates every ${SURICATA_UPDATE_INTERVAL}h)
  squid               TLS-intercepting proxy (optional)
  openvpn             Site-to-site VPN (alternative to WireGuard)
  freeradius3         RADIUS TOTP MFA server
  nmap                Network scanner for MGMT zone (optional)

${BOLD}WireGuard${RESET} is built into pfSense ${FW_VERSION}+ (VPN > WireGuard, port UDP/${WG_LISTEN_PORT})
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
EOF
    else
        cat <<EOF
${BOLD}OPNsense: System > Firmware > Plugins${RESET}
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  os-suricata         Suricata IDS/IPS plugin
  os-wireguard        WireGuard VPN plugin (listen: UDP/${WG_LISTEN_PORT})
  os-freeradius       FreeRADIUS TOTP MFA
  os-stunnel          TLS proxy (alternative to Squid)
  os-cicap            ICAP integration for content filtering (optional)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
EOF
    fi
}

# ── Suricata setup guide ──────────────────────────────────────────────────────
print_suricata_guide() {
    log_step "STEP 8 — Suricata IDS/IPS Configuration"

    cat <<EOF
${BOLD}Suricata Configuration Steps:${RESET}
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

1. Services > Suricata > Interfaces > Add
   Interface: WAN
   Mode: Inline IPS (Netmap or Legacy)
   EVE JSON Logging: Enabled
   Alert Logging: Enabled
   Blocking: Enabled

2. Global Settings > Update Rules
   Enable Auto-update: Yes
   Update Interval: ${SURICATA_UPDATE_INTERVAL}h

   Rule sources to enable:
   ✅ Emerging Threats Open
   ✅ Abuse.ch SSL Fingerprint list
   ✅ Feodo Tracker (botnet C2)
   ✅ ET/IoT (requires ET Pro subscription)

3. Per-interface rule categories to enable:
   et/iot, et/trojan, et/scan, et/drop

4. pfBlockerNG / OPNsense DNSBL:
   Feeds: Hphosts, SANS ISC, Abuse.ch URLhaus
   Action: Unbound Redirect (NXDOMAIN)

5. Forward Suricata EVE JSON to SIEM:
   Syslog destination: ${SYSLOG_IP}:${SYSLOG_PORT}
   Format: JSON (EVE)

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
EOF
}

# ── Firewall rule import ──────────────────────────────────────────────────────
print_firewall_rules_guide() {
    log_step "STEP 9 — Apply Firewall Rules and Aliases"

    cat <<EOF
${BOLD}Firewall > Aliases — Create these aliases:${RESET}
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

Name: Known_Malicious_IPs
Type: URL Table  |  Update: 1 day
URL:  https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset

Name: Spamhaus_DROP
Type: URL Table  |  Update: 1 day
URL:  https://www.spamhaus.org/drop/drop.txt

Name: Spamhaus_EDROP
Type: URL Table  |  Update: 1 day
URL:  https://www.spamhaus.org/drop/edrop.txt

Name: RFC1918_Private
Type: Network
Content: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16

${BOLD}Key rule: Admin WebGUI restrict${RESET}
  Source: ${ADMIN_JUMP_IP}  →  Dest: ${MGMT_GW}:${WEBGUI_PORT}  ACTION: ALLOW
  All other sources → Dest: WebGUI  ACTION: BLOCK

${BOLD}Key rule: WireGuard inbound${RESET}
  Source: WAN  →  Dest: WAN IP  Port: UDP/${WG_LISTEN_PORT}  ACTION: ALLOW

${BOLD}See README.md for the full per-VLAN Security Policy Table.${RESET}

${BOLD}Import base XML config (optional):${RESET}
  Diagnostics > Backup & Restore > Restore configuration
  Upload: configs/${FW_OS}-base.xml

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
EOF
}

# ── Hardening checklist reminder ──────────────────────────────────────────────
print_hardening_reminder() {
    log_step "STEP 10 — Apply Hardening Checklist"

    cat <<EOF
${BOLD}Quick Hardening Checklist (see HARDENING.md for full details):${RESET}
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

[ ] 1.  Disable SSH password auth — key-based only
[ ] 2.  Enable pfBlockerNG/DNSBL with threat feeds (update: every ${SURICATA_UPDATE_INTERVAL}h)
[ ] 3.  Configure remote syslog → ${SYSLOG_IP}:${SYSLOG_PORT}
[ ] 4.  Enable anti-spoofing + bogon filtering (WAN)
[ ] 5.  Set Suricata to Inline IPS mode on WAN
[ ] 6.  Enforce mTLS on PROD zone (deploy SPIFFE/Tornjak PKI)
[ ] 7.  Restrict WebGUI to ${ADMIN_JUMP_IP} only (port ${WEBGUI_PORT})
[ ] 8.  Verify Default Deny rule on all VLAN interfaces (${MGMT_VLAN_ID}/${PROD_VLAN_ID}/${IOT_VLAN_ID}/${GUEST_VLAN_ID}/${DMZ_VLAN_ID})
[ ] 9.  Configure WireGuard site-to-site with PSK (UDP/${WG_LISTEN_PORT})
[ ] 10. Enable FreeRADIUS TOTP MFA for admin accounts

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
EOF
}

# ── Final summary ─────────────────────────────────────────────────────────────
print_summary() {
    log_step "BUILD COMPLETE — Summary"

    cat <<EOF
${BOLD}${GREEN}
╔══════════════════════════════════════════════╗
║   Lab Build Guide Complete!                  ║
╚══════════════════════════════════════════════╝
${RESET}
${BOLD}Hypervisor:${RESET}    ${PLATFORM}
${BOLD}Firewall OS:${RESET}   ${FW_OS} ${FW_VERSION}
${BOLD}WAN:${RESET}           ${WAN_IP}
${BOLD}MGMT Zone:${RESET}     ${MGMT_SUBNET}  (VLAN ${MGMT_VLAN_ID})  GW: ${MGMT_GW}
${BOLD}PROD Zone:${RESET}     ${PROD_SUBNET}  (VLAN ${PROD_VLAN_ID})  GW: ${PROD_GW}
${BOLD}IOT Zone:${RESET}      ${IOT_SUBNET}  (VLAN ${IOT_VLAN_ID})  GW: ${IOT_GW}
${BOLD}GUEST Zone:${RESET}    ${GUEST_SUBNET}  (VLAN ${GUEST_VLAN_ID})  GW: ${GUEST_GW}
${BOLD}DMZ Zone:${RESET}      ${DMZ_SUBNET}  (VLAN ${DMZ_VLAN_ID})  GW: ${DMZ_GW}
${BOLD}Syslog/SIEM:${RESET}   ${SYSLOG_IP}:${SYSLOG_PORT}
${BOLD}Admin Jump:${RESET}    ${ADMIN_JUMP_IP}
${BOLD}WebGUI Port:${RESET}   ${WEBGUI_PORT}
${BOLD}WireGuard:${RESET}     UDP/${WG_LISTEN_PORT}

${BOLD}Next Steps:${RESET}
  1. Install ${FW_OS} ${FW_VERSION} on your ${PLATFORM} VM
  2. Complete VLAN interface assignment in WebGUI
  3. Install packages: Suricata, pfBlockerNG/DNSBL
  4. Import firewall rule set (see README.md)
  5. Apply all items in HARDENING.md
  6. Review AUDIT.md for weakpoints and remediations
  7. Test connectivity per Security Policy Table in README.md

${BOLD}Repository Documentation:${RESET}
  README.md              — Network design + firewall policy table
  configuration_logic.md — XML logic (aliases, FQ-CoDel, WireGuard PSK)
  HARDENING.md           — 10-step enterprise hardening checklist
  AUDIT.md               — Security audit findings + remediations
  DIAGRAMS.md            — Mermaid.js SPI flow diagrams

EOF
    log_ok "Lab build guide complete. Good luck, engineer!"
}

# ── Main ──────────────────────────────────────────────────────────────────────
main() {
    print_banner
    select_platform
    select_firewall_os
    collect_vlan_ids
    collect_network_params

    if [[ "${PLATFORM}" == "proxmox" ]]; then
        configure_proxmox_vswitches
    else
        configure_esxi_vswitches
    fi

    log_prompt "Download the ${FW_OS} ${FW_VERSION} ISO now? (y/N):"
    read -r DO_DOWNLOAD
    if [[ "${DO_DOWNLOAD,,}" == "y" ]]; then
        download_and_prepare_iso
    else
        log_info "Skipping ISO download. Manually download from:"
        log_info "  ${FW_ISO_URL}"
        log_info "  Save to your ISO datastore."
    fi

    print_vlan_config_reference
    print_package_guide
    print_suricata_guide
    print_firewall_rules_guide
    print_hardening_reminder
    print_summary
}

main "$@"
