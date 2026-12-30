#!/usr/bin/env bash
# MControl v1.2.0 — First Public Release · 2-Step MDesign Interactive Installer (Step 1: Iran/Foreign -> Step 2: Stable/Beta ± Engines)
MODULE_VERSION="1.2.0"
set -euo pipefail
umask 077

B='\033[1;34m'
G='\033[1;32m'
Y='\033[1;33m'
R='\033[1;31m'
C='\033[0;36m'
M='\033[1;35m'
W='\033[1;37m'
DIM='\033[2;37m'
NC='\033[0m'
FR='\033[1;33m'

if [[ "$(id -u)" -ne 0 ]]; then
    echo -e "  ${R}✖ Run as root: sudo bash install.sh [--wipe] [--mirror|--direct] [--stable|--beta|--full|--full-beta|--bundle] [port]${NC}" >&2
    exit 1
fi

INSTALL_DIR="/opt/mcontrol"
DATA_DIR="/var/lib/mcontrol"
CACHE_BUNDLE_DIR="${DATA_DIR}/cache/bundle"
BUNDLE_FILE="mcontrol-bundle-linux-amd64.tar.gz" # updated after ARCH detection

REPO="${MCONTROL_REPO:-htzserv/MControl}"
MIRROR_BASE="${MCONTROL_MIRROR_BASE:-https://c107328.parspack.net/c107328/MControl}"
MIRROR_BASE="${MIRROR_BASE%/}"

GH_STABLE_BASE="https://github.com/${REPO}/releases/latest/download"
GH_BETA_BASE="https://github.com/${REPO}/releases/download/beta-latest"
GH_BUNDLE_BASE="https://github.com/${REPO}/releases/download/bundle-latest"

MIRROR_STABLE_BASE="${MIRROR_BASE}"
MIRROR_BETA_BASE="${MIRROR_BASE}/beta-latest"
MIRROR_BUNDLE_BASE="${MIRROR_BASE}"

PORT=""
DO_WIPE=0
SOURCE=""        # mirror | direct
CHANNEL=""       # stable | beta
WITH_ENGINES=0   # 0 | 1
BUNDLE_ONLY=0    # 0 | 1
INTERACTIVE=1

for arg in "$@"; do
    case "$arg" in
        --wipe|wipe)             DO_WIPE=1 ;;
        --mirror|iran)           SOURCE="mirror"; INTERACTIVE=0 ;;
        --direct|foreign|github) SOURCE="direct"; INTERACTIVE=0 ;;
        --stable|stable)         CHANNEL="stable"; WITH_ENGINES=0; INTERACTIVE=0 ;;
        --full|full-stable)      CHANNEL="stable"; WITH_ENGINES=1; INTERACTIVE=0 ;;
        --beta|beta)             CHANNEL="beta";   WITH_ENGINES=0; INTERACTIVE=0 ;;
        --full-beta|beta-full)   CHANNEL="beta";   WITH_ENGINES=1; INTERACTIVE=0 ;;
        --bundle|engines)        BUNDLE_ONLY=1;    WITH_ENGINES=1; INTERACTIVE=0 ;;
        [0-9]*)                  PORT="$arg" ;;
    esac
done

if [[ -z "$PORT" && "$DO_WIPE" -eq 0 ]]; then
    if [[ -f "${DATA_DIR}/mcontrol.db" && -x "${INSTALL_DIR}/mcontrol" ]]; then
        PORT=$("${INSTALL_DIR}/mcontrol" -data "$DATA_DIR" -cli-get panel_port 2>/dev/null | tr -d '[:space:]' || true)
    elif [[ -f /etc/systemd/system/mcontrol.service ]]; then
        PORT=$(grep -oE -- '-port[[:space:]]+[0-9]+' /etc/systemd/system/mcontrol.service 2>/dev/null | awk '{print $2; exit}' || true)
    fi
fi
if [[ -z "$PORT" || ! "$PORT" =~ ^[0-9]+$ ]]; then
    PORT=$((20000 + RANDOM % 35000))
fi

case "$(uname -m)" in
    aarch64|arm64) ARCH="arm64" ;;
    *)             ARCH="amd64" ;;
esac
BUNDLE_FILE="mcontrol-bundle-linux-${ARCH}.tar.gz"

# ── Static IP Detection ──────────────────────────────────────────────────────
IP4=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}' || true)
[[ -n "${IP4:-}" ]] || IP4=$(hostname -I 2>/dev/null | awk '{print $1}' || true)
[[ -n "${IP4:-}" ]] || IP4="127.0.0.1"
IP6=$(ip -6 addr show scope global 2>/dev/null | awk '/inet6/{split($2,a,"/"); if(a[1] !~ /^f[cd]/){print a[1]; exit}}' || true)
[[ -n "${IP6:-}" ]] || IP6="OFF"
BETA_NUM=""

mc_detect_beta_num() {
    local b="" installed_ch=""
    if [[ -f "${DATA_DIR}/.channel" ]]; then
        installed_ch=$(tr -d '[:space:]' < "${DATA_DIR}/.channel" 2>/dev/null || true)
    fi
    if [[ "$CHANNEL" == "beta" || "$installed_ch" == "beta" ]]; then
        if [[ -f "${DATA_DIR}/.beta_build" ]]; then
            b=$(tr -d '[:space:]' < "${DATA_DIR}/.beta_build" 2>/dev/null || true)
        fi
        if [[ -z "$b" && -f "${DATA_DIR}/mcontrol.db" ]] && command -v python3 >/dev/null 2>&1; then
            b=$(python3 - "${DATA_DIR}/mcontrol.db" <<'PY' 2>/dev/null || true
import sqlite3, sys
try:
    con = sqlite3.connect(sys.argv[1])
    r = con.execute("SELECT value FROM settings WHERE key='installed_beta_build'").fetchone()
    if r and r[0] and r[0] != "0": print(r[0])
except Exception:
    pass
PY
)
        fi
    fi
    if [[ -z "$b" && "$CHANNEL" == "beta" ]]; then
        local meta_url="${GH_BETA_BASE}/beta-meta.json"
        [[ "$SOURCE" == "mirror" ]] && meta_url="${MIRROR_BETA_BASE}/beta-meta.json"
        local meta_json=""
        meta_json=$(curl -fsSL --connect-timeout 4 --max-time 6 "$meta_url" 2>/dev/null || true)
        if [[ -z "$meta_json" && "$SOURCE" != "mirror" ]]; then
            meta_json=$(curl -fsSL --connect-timeout 4 --max-time 6 "${MIRROR_BETA_BASE}/beta-meta.json" 2>/dev/null || true)
        fi
        if [[ -n "$meta_json" ]]; then
            b=$(printf '%s' "$meta_json" | grep -oE '"build"[[:space:]]*:[[:space:]]*[0-9]+' | grep -oE '[0-9]+' | head -n1 || true)
        fi
    fi
    BETA_NUM="$b"
}

draw_banner() {
    local sub_lbl="${1:-INSTALL MENU}" sub_col="${2:-$C}"
    local v6_col="$M"; [[ "$IP6" == "OFF" ]] && v6_col="$DIM"
    local boxw=68 border
    printf -v border '%*s' "$((boxw - 2))" ''
    border="${border// /═}"
    hdr_line() {
        local plain="$1" colored="$2" w=$((boxw - 4)) LC_CTYPE=C.UTF-8
        (( ${#plain} > w )) && { plain="${plain:0:$((w-1))}…"; colored="$plain"; }
        printf "  ${FR}║${NC} %b%*s ${FR}║${NC}\n" "$colored" "$((w - ${#plain}))" ""
    }
    clear 2>/dev/null || true
    echo ""
    printf "  ${FR}╔%s╗${NC}\n" "$border"
    local beta_tag=""
    if [[ "$CHANNEL" == "beta" ]]; then
        if [[ -n "${BETA_NUM:-}" ]]; then
            beta_tag=" [Beta #${BETA_NUM}]"
        else
            beta_tag=" [Beta]"
        fi
    elif [[ -n "${BETA_NUM:-}" && -f "${DATA_DIR}/.channel" && "$(tr -d '[:space:]' < "${DATA_DIR}/.channel" 2>/dev/null || true)" == "beta" ]]; then
        beta_tag=" [Beta #${BETA_NUM}]"
    fi
    hdr_line "MControl Installer  v${MODULE_VERSION}${beta_tag}  |  ${sub_lbl}" "${W}MControl Installer${NC}  ${C}v${MODULE_VERSION}${NC}${Y}${beta_tag}${NC}  ${DIM}|${NC}  ${sub_col}${sub_lbl}${NC}"
    hdr_line "IPv4: ${IP4}  |  Port: ${PORT}" "${DIM}IPv4:${NC} ${M}${IP4}${NC}  ${DIM}|  Port:${NC} ${C}${PORT}${NC}"
    hdr_line "IPv6: ${IP6}" "${DIM}IPv6:${NC} ${v6_col}${IP6}${NC}"
    printf "  ${FR}╚%s╝${NC}\n" "$border"
}

mc_group() {
    if [[ "${2:-}" == "first" ]]; then
        printf '\n  %b┌─[ %s ]%b\n' "$FR" "$1" "$NC"
    else
        printf '  %b│%b\n' "$FR" "$NC"
        printf '  %b├─[ %s ]%b\n' "$FR" "$1" "$NC"
    fi
    printf '  %b│%b\n' "$FR" "$NC"
}

mc_row() {
    local id="$1" label="$2" col="${3:-$C}" note="${4:-}"
    printf '  %b├─%b %b%-2s%b%b❯%b %b%s%b%b\n' \
        "$FR" "$NC" "$W" "$id" "$NC" "$DIM" "$NC" "$col" "$label" "$NC" "$note"
}

mc_footer() {
    printf '  %b│%b\n' "$FR" "$NC"
    printf '  %b├────────────────────────────────────────%b\n' "$FR" "$NC"
    printf '  %b└─%b %b0%b %b❯%b %b%s%b\n\n' \
        "$FR" "$NC" "$W" "$NC" "$DIM" "$NC" "$DIM" "$1" "$NC"
}

# ── Helper functions for Terminal Installer Menu (No Token Required) ─────────
mc_check_ip_info() {
    IP4=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}' || true)
    [[ -n "${IP4:-}" ]] || IP4=$(hostname -I 2>/dev/null | awk '{print $1}' || true)
    [[ -n "${IP4:-}" ]] || IP4="127.0.0.1"
    IP6=$(ip -6 addr show scope global 2>/dev/null | awk '/inet6/{split($2,a,"/"); if(a[1] !~ /^f[cd]/){print a[1]; exit}}' || true)
    [[ -n "${IP6:-}" ]] || IP6="OFF"
}

mc_show_info() {
    mc_check_ip_info
    local svc_st="inactive" active_p="$PORT"
    systemctl is-active --quiet mcontrol.service 2>/dev/null && svc_st="active"
    if [[ -f "${DATA_DIR}/mcontrol.db" ]] && command -v python3 >/dev/null 2>&1; then
        local db_p
        db_p=$(python3 - "${DATA_DIR}/mcontrol.db" <<'PY' 2>/dev/null || true
import sqlite3, sys
try:
    con = sqlite3.connect(sys.argv[1])
    r = con.execute("SELECT value FROM settings WHERE key='panel_port'").fetchone()
    if r and r[0]: print(r[0])
except Exception:
    pass
PY
)
        [[ -n "$db_p" ]] && active_p="$db_p"
    fi
    echo ""
    echo -e "  ${FR}┌─[ MCONTROL INFO ]${NC}"
    mc_detect_beta_num
    local ver_disp="v${MODULE_VERSION}"
    [[ -n "${BETA_NUM:-}" ]] && ver_disp="${ver_disp} (Beta #${BETA_NUM})"
    echo -e "  ${FR}├─${NC} ${DIM}Version  :${NC} ${C}${ver_disp}${NC}"
    echo -e "  ${FR}├─${NC} ${DIM}Service  :${NC} ${G}${svc_st}${NC}"
    echo -e "  ${FR}├─${NC} ${DIM}IPv4     :${NC} ${M}${IP4}${NC}"
    echo -e "  ${FR}├─${NC} ${DIM}IPv6     :${NC} ${M}${IP6}${NC}"
    echo -e "  ${FR}├─${NC} ${DIM}Port     :${NC} ${C}${active_p}${NC}"
    echo -e "  ${FR}└─${NC} ${DIM}URL      :${NC} ${C}http://${IP4}:${active_p}/${NC}"
    echo ""
    printf "  ${DIM}Press Enter to continue...${NC}"
    read -r _ < /dev/tty || true
}

mc_reset_user_pass() {
    local db_file="${DATA_DIR}/mcontrol.db"
    if [[ ! -f "$db_file" ]]; then
        echo -e "\n  ${R}✖ Database not found at ${db_file}.${NC}"
        sleep 1
        return 0
    fi
    echo ""
    printf "  ${C}New username (empty = keep): ${NC}"
    read -r nu < /dev/tty || nu=""
    nu=$(printf '%s' "$nu" | xargs)
    printf "  ${C}New password (min 8 chars): ${NC}"
    read -rs np < /dev/tty || np=""
    echo ""
    if [[ ${#np} -lt 8 ]]; then
        echo -e "  ${R}✖ Password must be at least 8 characters.${NC}"
        sleep 1
        return 0
    fi
    if [[ -x "${INSTALL_DIR}/mcontrol" ]] && MC_NEW_PASS="$np" "${INSTALL_DIR}/mcontrol" -data "$DATA_DIR" -cli-reset-creds -cli-user "$nu" 2>/dev/null; then
        systemctl restart mcontrol.service 2>/dev/null || true
        echo -e "  ${G}✓ Username/password updated (built-in bcrypt) & service restarted.${NC}"
        sleep 1
        return 0
    fi
    echo -e "  ${R}✖ Update MControl first so built-in credential reset is available.${NC}"
    sleep 1
}

mc_reset_port() {
    echo ""
    printf "  ${C}Enter new port (1-65535): ${NC}"
    read -r np_port < /dev/tty || np_port=""
    if [[ "$np_port" =~ ^[0-9]+$ ]] && (( np_port >= 1 && np_port <= 65535 )); then
        PORT="$np_port"
        if [[ -f "${DATA_DIR}/mcontrol.db" && -x "${INSTALL_DIR}/mcontrol" ]]; then
            "${INSTALL_DIR}/mcontrol" -data "$DATA_DIR" -cli-set "panel_port=${PORT}" 2>/dev/null || true
        fi
        if [[ -f /etc/systemd/system/mcontrol.service ]]; then
            sed -i -E "s/-port [0-9]+/-port ${PORT}/" /etc/systemd/system/mcontrol.service 2>/dev/null || true
            systemctl daemon-reload 2>/dev/null || true
            systemctl restart mcontrol.service 2>/dev/null || true
        fi
        echo -e "  ${G}✓ Port set to ${PORT}.${NC}"
    else
        echo -e "  ${R}✖ Invalid port.${NC}"
    fi
    sleep 1
}

mc_full_uninstall() {
    echo ""
    printf "  ${R}⚠ Uninstall MControl and delete ALL services, files & databases? [y/N]: ${NC}"
    read -r yn < /dev/tty || yn=""
    if [[ "$yn" =~ ^[Yy]$ ]]; then
        systemctl stop mcontrol.service mcontrol-outbound.service 2>/dev/null || true
        systemctl disable mcontrol.service mcontrol-outbound.service 2>/dev/null || true
        pkill -f "${INSTALL_DIR}/mcontrol" 2>/dev/null || true
        rm -f /etc/systemd/system/mcontrol.service               /etc/systemd/system/mcontrol-outbound.service               /etc/systemd/system/multi-user.target.wants/mcontrol.service               /etc/systemd/system/multi-user.target.wants/mcontrol-outbound.service               /usr/local/bin/mcontrol /usr/local/bin/mcontrol-menu
        rm -rf "$INSTALL_DIR" "$DATA_DIR" /root/mcontrol /etc/mcontrol
        systemctl daemon-reload 2>/dev/null || true
        systemctl reset-failed mcontrol.service mcontrol-outbound.service 2>/dev/null || true
        echo -e "\n  ${G}✓ MControl, services, configs & databases completely uninstalled.${NC}\n"
        exit 0
    fi
}

if [[ "$INTERACTIVE" -eq 1 ]] && [[ -r /dev/tty ]]; then
    mc_detect_beta_num
    while true; do
        mc_check_ip_info
        draw_banner "INSTALLER MENU" "$C"
        mc_group "ACTIONS" first
        mc_row "1" "Install"                  "$G"
        mc_row "2" "Update"                   "$C"
        mc_row "3" "Uninstall"                "$R"
        mc_row "4" "Show Info"                "$M"
        mc_row "5" "Reset Username / Password" "$Y"
        mc_row "6" "Reset Port"               "$Y"
        mc_row "7" "Check IP & Status"        "$G"
        mc_footer "Exit"
        printf "  ${C}Select [1-7, 0] ❯❯ ${NC}"
        read -r menu_opt < /dev/tty || exit 0
        case "$menu_opt" in
            1|2)
                echo ""
                echo -e "  ${C}Select Download Source:${NC}"
                echo -e "    ${G}1)${NC} Foreign / GitHub Direct (Main)"
                echo -e "    ${Y}2)${NC} Iran Mirror (ParsPack S3)"
                printf "  ${C}Source [1-2, default=1] ❯❯ ${NC}"
                read -r src_opt < /dev/tty || src_opt="1"
                if [[ "$src_opt" == "2" ]]; then SOURCE="mirror"; else SOURCE="direct"; fi
                echo ""
                echo -e "  ${C}Select Release Channel:${NC}"
                echo -e "    ${G}1)${NC} Stable (Production)"
                echo -e "    ${Y}2)${NC} Beta (Latest Rolling)"
                printf "  ${C}Channel [1-2, default=1] ❯❯ ${NC}"
                read -r ch_opt < /dev/tty || ch_opt="1"
                if [[ "$ch_opt" == "2" ]]; then CHANNEL="beta"; else CHANNEL="stable"; fi
                break ;;
            3)
                mc_full_uninstall ;;
            4)
                mc_show_info ;;
            5)
                mc_reset_user_pass ;;
            6)
                mc_reset_port ;;
            7)
                mc_check_ip_info
                echo -e "\n  ${G}✓ Checked — IPv4: ${M}${IP4}${G} | IPv6: ${M}${IP6}${G} | Port: ${C}${PORT}${NC}"
                sleep 1 ;;
            0|q|Q)
                echo ""; exit 0 ;;
            *)
                echo -e "  ${R}✖ Invalid selection.${NC}"; sleep 1 ;;
        esac
    done
fi

[[ -n "$CHANNEL" ]] || CHANNEL="stable"
[[ -n "$SOURCE" ]]  || SOURCE="direct"

# ── Resolve Download Bases ───────────────────────────────────────────────────
if [[ "$SOURCE" == "mirror" ]]; then
    SRC_LBL="IRAN MIRROR"
    BUNDLE_BASE="$MIRROR_BUNDLE_BASE"
    if [[ "$CHANNEL" == "beta" ]]; then
        RELEASE_BASE="$MIRROR_BETA_BASE"
    else
        RELEASE_BASE="$MIRROR_STABLE_BASE"
    fi
else
    SRC_LBL="FOREIGN (GITHUB)"
    BUNDLE_BASE="$GH_BUNDLE_BASE"
    if [[ "$CHANNEL" == "beta" ]]; then
        RELEASE_BASE="$GH_BETA_BASE"
    else
        RELEASE_BASE="$GH_STABLE_BASE"
    fi
fi

[[ -n "${MCONTROL_RELEASE_BASE:-}" ]] && RELEASE_BASE="$MCONTROL_RELEASE_BASE"

PKG_LBL="${CHANNEL^^}"
[[ "$WITH_ENGINES" -eq 1 ]] && PKG_LBL="${CHANNEL^^} + ENGINES"
[[ "$BUNDLE_ONLY" -eq 1 ]] && PKG_LBL="ENGINES BUNDLE"

[[ "$CHANNEL" == "beta" ]] && mc_detect_beta_num
draw_banner "${PKG_LBL} · ${SRC_LBL}" "$( [[ "$SOURCE" == "mirror" ]] && echo "$G" || echo "$C" )"
echo ""
echo -e "  ${FR}┌─[ EXECUTION ]${NC}"
echo -e "  ${FR}│${NC}"

if [[ "$DO_WIPE" -eq 1 && "$BUNDLE_ONLY" -eq 0 ]]; then
    echo -e "  ${FR}├─${NC} ${Y}Wiping previous MControl binaries, services & databases...${NC}"
    systemctl disable --now mcontrol.service 2>/dev/null || true
    rm -f /etc/systemd/system/mcontrol.service /usr/local/bin/mcontrol /usr/local/bin/mcontrol-menu
    rm -rf /opt/mcontrol /var/lib/mcontrol /root/mcontrol /etc/mcontrol
    systemctl daemon-reload 2>/dev/null || true
    echo -e "  ${FR}├─${NC} ${G}✓ Previous installation completely wiped.${NC}"
fi

if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
    echo -e "  ${FR}├─${NC} ${C}Installing curl & ca-certificates...${NC}"
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update -y >/dev/null && apt-get install -y curl ca-certificates >/dev/null
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y curl ca-certificates >/dev/null
    fi
fi

MC_LAST_DL_ERR=""
mc_http_fetch() {
    local url="$1" dest="$2"
    MC_LAST_DL_ERR=""
    rm -f "$dest" 2>/dev/null || true
    if command -v curl >/dev/null 2>&1; then
        local rc=0 err=""
        err=$(curl -4 -fsSL --connect-timeout 10 --speed-limit 8192 --speed-time 8 --max-time 180 "$url" -o "$dest" 2>&1) || rc=$?
        if [[ "$rc" -eq 0 && -s "$dest" ]]; then return 0; fi
        [[ "$rc" -eq 0 ]] && rc=1
        case "$rc" in
            6|7)
                rm -f "$dest" 2>/dev/null || true
                rc=0
                err=$(curl -fsSL --connect-timeout 10 --speed-limit 8192 --speed-time 8 --max-time 180 "$url" -o "$dest" 2>&1) || rc=$?
                if [[ "$rc" -eq 0 && -s "$dest" ]]; then return 0; fi
                [[ "$rc" -eq 0 ]] && rc=1
                ;;
        esac
        MC_LAST_DL_ERR=$(printf '%s\n' "$err" | tr '\r\n' ' ' | sed -E 's/[[:space:]]+/ /g' | cut -c1-180)
        rm -f "$dest" 2>/dev/null || true
        return "$rc"
    elif command -v wget >/dev/null 2>&1; then
        local wrc=0 werr=""
        if command -v timeout >/dev/null 2>&1; then
            werr=$(timeout 180 wget -4 --tries=1 --timeout=15 -O "$dest" "$url" 2>&1) || wrc=$?
            if [[ "$wrc" -eq 0 && -s "$dest" ]]; then return 0; fi
            [[ "$wrc" -eq 0 ]] && wrc=1
            rm -f "$dest" 2>/dev/null || true
            if [[ "$wrc" -eq 4 ]]; then
                wrc=0
                werr=$(timeout 180 wget --tries=1 --timeout=15 -O "$dest" "$url" 2>&1) || wrc=$?
                if [[ "$wrc" -eq 0 && -s "$dest" ]]; then return 0; fi
                [[ "$wrc" -eq 0 ]] && wrc=1
            fi
        else
            werr=$(wget --tries=1 --timeout=15 -O "$dest" "$url" 2>&1) || wrc=$?
            if [[ "$wrc" -eq 0 && -s "$dest" ]]; then return 0; fi
            [[ "$wrc" -eq 0 ]] && wrc=1
        fi
        MC_LAST_DL_ERR=$(printf '%s\n' "$werr" | tail -n 2 | tr '\r\n' ' ' | sed -E 's/[[:space:]]+/ /g' | cut -c1-180)
        rm -f "$dest" 2>/dev/null || true
        (( wrc == 0 )) && wrc=1
        return "$wrc"
    else
        MC_LAST_DL_ERR="neither curl nor wget installed"
        return 127
    fi
}

mc_alt_url() {
    local url="$1"
    case "$url" in
        "${GH_BETA_BASE}/"*)     printf '%s\n' "${MIRROR_BETA_BASE}/${url#${GH_BETA_BASE}/}" ;;
        "${GH_BUNDLE_BASE}/"*)   printf '%s\n' "${MIRROR_BUNDLE_BASE}/${url#${GH_BUNDLE_BASE}/}" ;;
        "${GH_STABLE_BASE}/"*)   printf '%s\n' "${MIRROR_STABLE_BASE}/${url#${GH_STABLE_BASE}/}" ;;
        "${MIRROR_BETA_BASE}/"*) printf '%s\n' "${GH_BETA_BASE}/${url#${MIRROR_BETA_BASE}/}" ;;
        "${MIRROR_STABLE_BASE}/mcontrol-bundle-"*)
            printf '%s\n' "${GH_BUNDLE_BASE}/${url#${MIRROR_STABLE_BASE}/}" ;;
        "${MIRROR_STABLE_BASE}/"*)
            printf '%s\n' "${GH_STABLE_BASE}/${url#${MIRROR_STABLE_BASE}/}" ;;
        *) printf '' ;;
    esac
}

mc_dl() {
    local url="$1" dest="$2" alt="" pri_err=""
    alt=$(mc_alt_url "$url")
    if [[ "$SOURCE" == "mirror" ]]; then
        mc_http_fetch "$url" "$dest" && return 0
        pri_err="$MC_LAST_DL_ERR"
        [[ -n "$alt" ]] && mc_http_fetch "$alt" "$dest" && return 0
        [[ -n "$pri_err" ]] && MC_LAST_DL_ERR="mirror: ${pri_err}${MC_LAST_DL_ERR:+ | fallback: $MC_LAST_DL_ERR}"
        return 1
    else
        mc_http_fetch "$url" "$dest" && return 0
        pri_err="$MC_LAST_DL_ERR"
        [[ -n "$alt" ]] && mc_http_fetch "$alt" "$dest" && return 0
        mc_http_fetch "https://gh-proxy.com/${url}" "$dest" && return 0
        [[ -n "$pri_err" ]] && MC_LAST_DL_ERR="github: ${pri_err}${MC_LAST_DL_ERR:+ | fallback: $MC_LAST_DL_ERR}"
        return 1
    fi
}

install_engines_bundle() {
    local want_em="3e00"
    [[ "$ARCH" == "arm64" ]] && want_em="b700"
    mkdir -p "$CACHE_BUNDLE_DIR" /usr/local/bin
    local dst="${CACHE_BUNDLE_DIR}/${BUNDLE_FILE}"
    local tmp_b="${dst}.tmp"
    local tmp_sha="${dst}.sha256"

    echo -e "  ${FR}├─${NC} ${C}Downloading Static Engines Bundle (${SRC_LBL})...${NC}"
    if ! mc_dl "${BUNDLE_BASE}/${BUNDLE_FILE}" "$tmp_b"; then
        rm -f "$tmp_b"
        echo -e "  ${FR}├─${NC} ${R}✖ Bundle download failed from ${BUNDLE_BASE}/${BUNDLE_FILE}${MC_LAST_DL_ERR:+ (${MC_LAST_DL_ERR})}${NC}"
        return 1
    fi
    if ! mc_dl "${BUNDLE_BASE}/${BUNDLE_FILE}.sha256" "$tmp_sha"; then
        rm -f "$tmp_b"
        echo -e "  ${FR}├─${NC} ${R}✖ Bundle checksum unavailable. Aborted.${NC}"
        return 1
    else
        local exp got
        exp=$(awk '{print $1}' "$tmp_sha" | tr -d '[:space:]')
        got=$(sha256sum "$tmp_b" | awk '{print $1}')
        rm -f "$tmp_sha"
        if [[ -z "$exp" || "${exp,,}" != "${got,,}" ]]; then
            rm -f "$tmp_b"
            echo -e "  ${FR}├─${NC} ${R}✖ Bundle SHA-256 mismatch! Aborted.${NC}"
            return 1
        fi
        echo -e "  ${FR}├─${NC} ${G}✓ Bundle SHA-256 verified.${NC}"
    fi
    mv -f "$tmp_b" "$dst"
    chmod 644 "$dst"
    echo -e "  ${FR}├─${NC} ${G}✓ Cached in Master Cache: ${W}${dst}${NC}"

    if tar -tzf "$dst" >/dev/null 2>&1; then
        local ext_tmp
        ext_tmp="$(mktemp -d)"
        tar -xzf "$dst" -C "$ext_tmp" 2>/dev/null || true
        if [[ -d "${ext_tmp}/bin" ]]; then
            for f in "${ext_tmp}"/bin/*; do
                [[ -f "$f" ]] || continue
                if command -v od >/dev/null 2>&1; then
                    local mg em
                    mg=$(od -An -tx1 -N4 "$f" 2>/dev/null | tr -d ' \n\r')
                    if [[ "$mg" == 7f454c46* ]]; then
                        em=$(od -An -tx1 -j18 -N2 "$f" 2>/dev/null | tr -d ' \n\r')
                        [[ "$em" == "$want_em" ]] || continue
                    fi
                fi
                install -m 0755 "$f" "/usr/local/bin/$(basename "$f")"
            done
            [[ -x /usr/local/bin/bh ]] && ln -sf /usr/local/bin/bh /usr/local/bin/backhaul || true
            echo -e "  ${FR}├─${NC} ${G}✓ Static engines extracted to /usr/local/bin.${NC}"
        fi
        rm -rf "$ext_tmp"
    fi
}

if [[ "$BUNDLE_ONLY" -eq 1 ]]; then
    install_engines_bundle
    echo -e "  ${FR}└─${NC} ${G}✓ Static Engines & Prereqs Bundle ready.${NC}\n"
    exit 0
fi

# ── Panel Installation (Stable / Beta, with optional Static Engines Bundle) ──
TMPD="$(mktemp -d)"
cleanup() { [[ -n "${TMPD:-}" ]] && rm -rf "$TMPD"; }
trap cleanup EXIT

if [[ "$CHANNEL" == "beta" ]]; then
    if mc_dl "${RELEASE_BASE}/beta-meta.json" "${TMPD}/beta-meta.json" && [[ -s "${TMPD}/beta-meta.json" ]]; then
        BETA_NUM=$(grep -oE '"build"[[:space:]]*:[[:space:]]*[0-9]+' "${TMPD}/beta-meta.json" 2>/dev/null | grep -oE '[0-9]+' | head -n1 || true)
    fi
fi
BIN_NAME="mcontrol-linux-${ARCH}"
echo -e "  ${FR}├─${NC} ${C}Downloading MControl (${CHANNEL^^} · ${ARCH}) from ${SRC_LBL}...${NC}"
if ! mc_dl "${RELEASE_BASE}/${BIN_NAME}" "${TMPD}/${BIN_NAME}"; then
    echo -e "  ${FR}└─${NC} ${R}✖ Download failed from ${RELEASE_BASE}/${BIN_NAME}${MC_LAST_DL_ERR:+ (${MC_LAST_DL_ERR})}${NC}"
    exit 1
fi
if ! mc_dl "${RELEASE_BASE}/${BIN_NAME}.sha256" "${TMPD}/${BIN_NAME}.sha256"; then
    echo -e "  ${FR}└─${NC} ${R}✖ Checksum file unavailable. Refusing to install an unverified binary.${NC}"
    exit 1
else
    (cd "$TMPD" && sha256sum -c "${BIN_NAME}.sha256" >/dev/null)
    echo -e "  ${FR}├─${NC} ${G}✓ Panel binary SHA-256 verified.${NC}"
fi
BIN="${TMPD}/${BIN_NAME}"

CLI_SRC=""
if mc_dl "${RELEASE_BASE}/mcontrol-cli.sh" "${TMPD}/mcontrol-cli.sh"; then
    CLI_SRC="${TMPD}/mcontrol-cli.sh"
elif mc_dl "${RELEASE_BASE}/main.sh" "${TMPD}/main.sh"; then
    CLI_SRC="${TMPD}/main.sh"
fi
VERSION_TXT="$(mc_dl "${RELEASE_BASE}/VERSION" "${TMPD}/VERSION" && tr -d '[:space:]' < "${TMPD}/VERSION" || echo "${MODULE_VERSION}")"
[[ -n "$VERSION_TXT" ]] || VERSION_TXT="$MODULE_VERSION"

mkdir -p "$INSTALL_DIR" "$DATA_DIR"
chmod 700 "$DATA_DIR"
install -m 0755 "$BIN" "$INSTALL_DIR/mcontrol"
printf '%s\n' "$CHANNEL" > "${DATA_DIR}/.channel"
printf '%s\n' "$SOURCE"  > "${DATA_DIR}/.source"
if [[ "$CHANNEL" == "beta" ]]; then
    if [[ "${BETA_NUM:-}" =~ ^[0-9]+$ ]]; then
        printf '%s\n' "$BETA_NUM" > "${DATA_DIR}/.beta_build"
    fi
    [[ -s "${TMPD}/beta-meta.json" ]] && cp -f "${TMPD}/beta-meta.json" "${DATA_DIR}/beta-meta.json"
    if [[ "${BETA_NUM:-}" =~ ^[0-9]+$ && -f "${DATA_DIR}/mcontrol.db" ]]; then
        "${INSTALL_DIR}/mcontrol" -data "$DATA_DIR" -cli-set "installed_beta_build=${BETA_NUM}" 2>/dev/null || true
        "${INSTALL_DIR}/mcontrol" -data "$DATA_DIR" -cli-set "beta_builds=1" 2>/dev/null || true
    fi
else
    rm -f "${DATA_DIR}/.beta_build" "${DATA_DIR}/beta-meta.json" 2>/dev/null || true
    if [[ -f "${DATA_DIR}/mcontrol.db" ]]; then
        "${INSTALL_DIR}/mcontrol" -data "$DATA_DIR" -cli-set "installed_beta_build=0" 2>/dev/null || true
        "${INSTALL_DIR}/mcontrol" -data "$DATA_DIR" -cli-set "beta_builds=0" 2>/dev/null || true
    fi
fi
if [[ -n "$CLI_SRC" && -f "$CLI_SRC" ]]; then
    install -m 0755 "$CLI_SRC" /usr/local/bin/mcontrol
    echo -e "  ${FR}├─${NC} ${G}✓ Terminal menu installed (${W}mcontrol${G}).${NC}"
fi

if [[ "$WITH_ENGINES" -eq 1 ]]; then
    install_engines_bundle || echo -e "  ${FR}├─${NC} ${Y}⚠ Bundle step skipped (can retry later).${NC}"
fi

ENV_LINE=""
[[ -n "${GOPROXY:-}" ]] && ENV_LINE="Environment=GOPROXY=${GOPROXY}"
cat > /etc/systemd/system/mcontrol.service <<UNIT
[Unit]
Description=MControl Central Panel (MDesign)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=60
StartLimitBurst=10

[Service]
Type=simple
ExecStart=${INSTALL_DIR}/mcontrol -port ${PORT} -data ${DATA_DIR}
ExecStopPost=/bin/bash -c 'if [ "\$\$SERVICE_RESULT" != "success" ] && [ -f ${DATA_DIR}/.update_pending ] && [ -f ${INSTALL_DIR}/mcontrol.old ]; then mv -f ${INSTALL_DIR}/mcontrol.old ${INSTALL_DIR}/mcontrol && chmod 0755 ${INSTALL_DIR}/mcontrol && rm -f ${DATA_DIR}/.update_pending; fi'
Restart=always
RestartSec=2
TimeoutStopSec=15
LimitNOFILE=65535
Environment=GOGC=50
Environment=GOMEMLIMIT=256MiB
MemoryHigh=384M
MemoryMax=768M
TasksMax=512
LogRateLimitIntervalSec=30s
LogRateLimitBurst=200
${ENV_LINE}

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable mcontrol.service >/dev/null 2>&1
systemctl restart mcontrol.service

sleep 2

BETA_DISP=""
BETA_LINE=""
if [[ "$CHANNEL" == "beta" ]]; then
    BETA_DISP=" · Beta #${BETA_NUM:-latest}"
    BETA_LINE="  ${FR}├─${NC} ${W}Beta Version :${NC} ${Y}v${VERSION_TXT}-beta.${BETA_NUM:-latest}${NC}\n"
fi

# Read active panel settings from SQLite DB (if already initialized)
SVC_STATE=$(systemctl is-active mcontrol.service 2>/dev/null || echo "unknown")
PANEL_DOMAIN=""
PANEL_WPATH=""
PANEL_SCHEME="http"
if [[ -f "${DATA_DIR}/tls.crt" && -f "${DATA_DIR}/tls.key" ]]; then
    PANEL_SCHEME="https"
fi
if [[ -f "${DATA_DIR}/mcontrol.db" && -x "${INSTALL_DIR}/mcontrol" ]]; then
    if [[ "$SOURCE" == "mirror" && -n "${MIRROR_BASE:-}" ]]; then
        "${INSTALL_DIR}/mcontrol" -data "$DATA_DIR" -cli-set "panel_mirror_url=${MIRROR_BASE}" 2>/dev/null || true
        "${INSTALL_DIR}/mcontrol" -data "$DATA_DIR" -cli-set "iran_mirror_url=${MIRROR_BASE}" 2>/dev/null || true
    fi
    PANEL_DOMAIN=$("${INSTALL_DIR}/mcontrol" -data "$DATA_DIR" -cli-get listen_domain 2>/dev/null | tr -d '[:space:]' || true)
    PANEL_WPATH=$("${INSTALL_DIR}/mcontrol" -data "$DATA_DIR" -cli-get web_path 2>/dev/null | tr -d '[:space:]' | sed 's#^/*##; s#/*$##' || true)
fi
PANEL_HOST="${PANEL_DOMAIN:-$IP4}"
PANEL_URL="${PANEL_SCHEME}://${PANEL_HOST}:${PORT}/"
[[ -n "$PANEL_WPATH" ]] && PANEL_URL="${PANEL_SCHEME}://${PANEL_HOST}:${PORT}/${PANEL_WPATH}/"

echo ""
echo -e "  ${FR}╔══════════════════════════════════════════════════════════╗${NC}"
echo -e "  ${FR}║${NC}  ${G}✓ MControl Installation Complete — Panel Settings${NC}"
echo -e "  ${FR}╠══════════════════════════════════════════════════════════╣${NC}"
echo -e "  ${FR}├─${NC} ${W}Service      :${NC} ${G}${SVC_STATE}${NC} (v${VERSION_TXT}${BETA_DISP} · ${PKG_LBL})"
echo -e "  ${FR}├─${NC} ${W}Source       :${NC} ${C}${SRC_LBL}${NC} (${CHANNEL^^})"
[[ -n "$BETA_LINE" ]] && printf '%b' "$BETA_LINE"
echo -e "  ${FR}├─${NC} ${W}Panel URL    :${NC} ${C}${PANEL_URL}${NC}"
if [[ -s "${DATA_DIR}/setup.token" ]]; then
    echo -e "  ${FR}├─${NC} ${W}Setup Token  :${NC} ${Y}$(tr -d '[:space:]' < "${DATA_DIR}/setup.token")${NC}"
fi
echo -e "  ${FR}├─${NC} ${W}Port / Proto :${NC} ${Y}${PORT}${NC} (${PANEL_SCHEME^^})"
[[ -n "$PANEL_WPATH" ]] && echo -e "  ${FR}├─${NC} ${W}Web Path     :${NC} ${Y}/${PANEL_WPATH}/${NC}"
echo -e "  ${FR}├─${NC} ${W}Data Dir     :${NC} ${DIM}${DATA_DIR}${NC}"
echo -e "  ${FR}└─${NC} ${W}CLI Command  :${NC} ${Y}mcontrol${NC}"
echo -e "  ${FR}╚══════════════════════════════════════════════════════════╝${NC}"
echo ""

if command -v xdg-open >/dev/null 2>&1 && [[ -n "${DISPLAY:-}" ]]; then
    xdg-open "${PANEL_URL}" >/dev/null 2>&1 || true
elif command -v open >/dev/null 2>&1; then
    open "${PANEL_URL}" >/dev/null 2>&1 || true
fi

if [[ -x /usr/local/bin/mcontrol ]]; then
    if [[ -t 1 && -r /dev/tty ]]; then
        printf "  ${Y}Press [Enter] to open MControl CLI menu...${NC}"
        read -r _ </dev/tty || true
        exec /usr/local/bin/mcontrol </dev/tty
    elif [[ -t 0 && -t 1 ]]; then
        printf "  ${Y}Press [Enter] to open MControl CLI menu...${NC}"
        read -r _ || true
        exec /usr/local/bin/mcontrol
    fi
fi
