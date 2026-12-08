#!/bin/bash
# VPN kill switch — установщик.
#
# Создаёт рядом с собой скрипты:
#   ./on         — интернет только через VPN (сохраняется после перезагрузки)
#   ./off        — обычный интернет
#   ./uninstall  — убрать всё и вернуть как было
#
# Запуск:
#   ./setup.sh            проверки → план → вопрос «Продолжить?» → установка
#   ./setup.sh --check    только проверки и план, ничего не меняет
#   ./setup.sh -y         без вопросов
#
# Работа интернета во время установки не меняется. Как всё устроено — docs/DESIGN.md.

set -euo pipefail
umask 022
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

KS_SCRIPT="setup"
KS_VERSION="2"
TABLE="vpn_killswitch"
RULES_DIR="/etc/vpn-killswitch"
RULES_FILE="/etc/vpn-killswitch/rules.nft"
UNIT="vpn-killswitch.service"
UNIT_FILE="/etc/systemd/system/vpn-killswitch.service"

# Путь к setup.sh запоминается до всего остального (проверка 1).
SETUP_SRC="${BASH_SOURCE[0]:-}"

###############################################################################
# Общий код. Он выполняется в setup.sh и дословно встраивается в on, off и
# uninstall, поэтому каждый из них самодостаточен.
###############################################################################
IFS= read -r -d '' KS_LIB_COMMON <<'KS_LIB_EOF' || true
# ============================ общий код ============================
KS_SELF=""
KS_DIR=""
KS_LOG_OK=0
KS_LOG_WARNED=0
KS_LOG_STARTED=0
KS_LOG_DIR=""
KS_LOG_FILE=""
KS_LOG_UID=0
KS_LOG_GID=0
KS_TRACE_FILE=""
KS_TRACE_FD=""
KS_LOG_FD=""
KS_START_US=0
KS_LAST_OUT=""
KS_NO_DETAILS=0
KS_STATE_FULL_AFTER=0
KS_WAS_ON=0
KS_TMPFILES=()
# Общий код вставлен во все скрипты, а эти переменные читает не каждый:
# KS_WAS_ON — off; KS_LAST_OUT — on и setup; UNIT_FILE — on, uninstall и setup.
# Пустая команда «читает» их, чтобы shellcheck не считал их лишними (SC2034)
# в остальных скриптах. На работу не влияет.
: "$KS_WAS_ON" "$KS_LAST_OUT" "$UNIT_FILE"

# Текст аварийного восстановления (docs/DESIGN.md, раздел 11).
ks_emergency_text() {
    cat <<'EOT'
Вернуть обычный интернет вручную:
  sudo nft delete table inet vpn_killswitch
  sudo systemctl disable vpn-killswitch.service
  sudo rm -f /etc/vpn-killswitch/rules.nft

Что происходило — в файле logs/killswitch.log рядом с setup.sh.
Что происходило при загрузке компьютера — команда:
  journalctl -b -u vpn-killswitch.service
EOT
}

ks_init_paths() {
    KS_SELF=$(readlink -f -- "$1")
    KS_DIR=$(dirname -- "$KS_SELF")
}

# Если запущено не от root — перезапуск через sudo (до открытия журнала).
ks_elevate() {
    if [[ $EUID -eq 0 ]]; then
        return 0
    fi
    if ! command -v sudo >/dev/null 2>&1; then
        printf '%s\n' "Нужны права администратора, а программа sudo не найдена. Запустите от имени root." >&2
        exit 1
    fi
    exec sudo -- "$BASH" "$KS_SELF" "$@"
}

ks_now_us() {
    local t=${EPOCHREALTIME/[.,]/}
    printf '%s\n' "$t"
}

ks_elapsed() {
    local now d
    now=$(ks_now_us)
    d=$(( now - KS_START_US ))
    printf '%d.%d\n' $(( d / 1000000 )) $(( (d % 1000000) / 100000 ))
}

# Склеить строки stdin в одну через разделитель $1.
ks_join() {
    awk -v s="$1" 'NR > 1 { printf "%s", s } { printf "%s", $0 } END { print "" }'
}

# ---------------------------- журнал ----------------------------

ks_log_disable() {
    KS_LOG_OK=0
    if [[ $KS_LOG_WARNED == 0 ]]; then
        KS_LOG_WARNED=1
        printf '%s\n' "Предупреждение: журнал недоступен, продолжаю без него." >&2 || true
    fi
    return 0
}

ks_chown_log() {
    chown -h "$KS_LOG_UID:$KS_LOG_GID" -- "$@" 2>/dev/null || true
}

# Открытый дескриптор $1 — именно файл $2 (полный путь без ссылок): обычный файл с
# одной жёсткой ссылкой. Печатает «владелец|размер». Root пишет в папку пользователя,
# и между проверкой и открытием файл или папку могли подменить ссылкой на системный
# файл. Поэтому сверяется путь, который ядро сообщает для уже открытого дескриптора.
ks_fd_check() {
    local info real
    real=$(readlink -- "/proc/self/fd/$1" 2>/dev/null) || return 1
    if [[ $real != "$2" ]]; then return 1; fi
    info=$(stat -L -c '%F|%h|%u|%s' -- "/proc/self/fd/$1" 2>/dev/null) || return 1
    case $info in
        "regular file|1|"*|"regular empty file|1|"*) ;;
        *) return 1 ;;
    esac
    printf '%s\n' "${info#*|*|}"
}

# Дескриптор журнала безопасен: ks_fd_check и владелец — пользователь или root.
ks_fd_is_safe() {
    local st
    st=$(ks_fd_check "$1" "$2") || return 1
    case ${st%%|*} in
        "$KS_LOG_UID"|0) return 0 ;;
    esac
    return 1
}

# Открыть файл $2 на дозапись в переменную-дескриптор $1 с проверкой.
ks_open_safe() {
    local _ks_fd new=0
    if [[ -L $2 || ( -e $2 && ! -f $2 ) ]]; then return 1; fi
    if [[ ! -e $2 ]]; then new=1; fi
    { exec {_ks_fd}>>"$2"; } 2>/dev/null || return 1
    if ! ks_fd_is_safe "$_ks_fd" "$2"; then
        exec {_ks_fd}>&-
        return 1
    fi
    if (( new )); then ks_chown_log "$2"; fi
    printf -v "$1" '%s' "$_ks_fd"
}

# Подготовка logs/ и ротация. Ненулевой код = журнал недоступен.
ks_log_prepare() {
    local d=$KS_LOG_DIR f=$KS_LOG_FILE size
    if [[ -L $d ]]; then return 1; fi
    if [[ ! -e $d ]]; then
        mkdir -m 0755 -- "$d" 2>/dev/null || return 1
        ks_chown_log "$d"
    fi
    if [[ ! -d $d ]]; then return 1; fi
    if [[ -f $f && ! -L $f ]]; then
        size=$(stat -c %s -- "$f" 2>/dev/null) || size=0
        if (( size > 1048576 )); then
            rm -f -- "$f.3" 2>/dev/null || true
            if [[ -f $f.2 ]]; then mv -f -- "$f.2" "$f.3" 2>/dev/null || true; fi
            if [[ -f $f.1 ]]; then mv -f -- "$f.1" "$f.2" 2>/dev/null || true; fi
            # ротация не удалась (папка защищена от изменений) — журнал не растёт бесконечно
            mv -f -- "$f" "$f.1" 2>/dev/null || return 1
        fi
    fi
    ks_open_safe KS_LOG_FD "$f" || return 1
    return 0
}

# Трассировка bash в logs/trace/, хранятся последние 30 файлов.
ks_trace_start() {
    local td="$KS_LOG_DIR/trace" name tf i n
    local -a files
    if [[ -L $td ]]; then return 0; fi
    if [[ ! -e $td ]]; then
        mkdir -m 0755 -- "$td" 2>/dev/null || return 0
        ks_chown_log "$td"
    fi
    if [[ ! -d $td ]]; then return 0; fi
    files=("$td"/*.trace)
    if [[ -e ${files[0]} || -L ${files[0]} ]]; then
        n=${#files[@]}
        for (( i = 0; i < n - 29; i++ )); do
            rm -f -- "${files[i]}" 2>/dev/null || true
        done
    fi
    printf -v name '%(%Y-%m-%d_%H-%M-%S)T_%s_%s.trace' -1 "$KS_SCRIPT" "$$"
    tf="$td/$name"
    if [[ -e $tf || -L $tf ]]; then return 0; fi
    if ks_open_safe KS_TRACE_FD "$tf"; then
        KS_TRACE_FILE=$tf
        BASH_XTRACEFD=$KS_TRACE_FD
        PS4='+ ${BASH_SOURCE##*/}:${LINENO}: '
        set -x
    else
        ks_log WARN "не удалось создать файл трассировки"
    fi
    return 0
}

ks_log_init() {
    KS_LOG_DIR="$KS_DIR/logs"
    KS_LOG_FILE="$KS_LOG_DIR/killswitch.log"
    KS_LOG_UID=${SUDO_UID:-0}
    KS_LOG_GID=${SUDO_GID:-0}
    if [[ ! $KS_LOG_UID =~ ^[0-9]+$ ]]; then KS_LOG_UID=0; fi
    if [[ ! $KS_LOG_GID =~ ^[0-9]+$ ]]; then KS_LOG_GID=0; fi
    if ks_log_prepare; then
        KS_LOG_OK=1
        ks_trace_start || true
    else
        ks_log_disable
    fi
    return 0
}

# ks_log УРОВЕНЬ текст. Строки после первой пишутся с отступом.
# Никогда не завершается ошибкой.
ks_log() {
    if [[ $KS_LOG_OK != 1 ]]; then return 0; fi
    local level=$1 ts head line out="" first=1
    shift
    local -a lines
    printf -v ts '%(%Y-%m-%d %H:%M:%S)T' -1 || true
    printf -v head '%s [%s] [pid %s] %-6s' "$ts" "$KS_SCRIPT" "$$" "$level" || true
    mapfile -t lines <<<"$*" 2>/dev/null || true
    for line in "${lines[@]}"; do
        if (( first )); then
            out+="$head $line"$'\n'
            first=0
        else
            out+="$head     $line"$'\n'
        fi
    done
    { printf '%s' "$out" >&"$KS_LOG_FD"; } 2>/dev/null || ks_log_disable
    return 0
}

ks_log_start() {
    local who=${SUDO_USER:-root} tr="" name=$KS_SCRIPT
    KS_START_US=$(ks_now_us)
    if [[ $name == setup ]]; then name="setup.sh"; fi
    if [[ -n $KS_TRACE_FILE ]]; then tr=", трассировка trace/${KS_TRACE_FILE##*/}"; fi
    ks_log INFO "Запуск: ./$name${*:+ $*} (пользователь $who, версия $KS_VERSION, папка $KS_DIR$tr)"
    KS_LOG_STARTED=1
}

# ------------------------- вывод пользователю -------------------------

ks_say() {
    printf '%s\n' "$*" || true
    ks_log INFO "$*"
}

ks_warn() {
    printf 'Предупреждение: %s\n' "$*" >&2 || true
    ks_log WARN "$*"
}

ks_error() {
    printf '%s\n' "$*" >&2 || true
    ks_log ERROR "$*"
}

# Техническая причина отдельной строкой «Подробности: …» (первые строки вывода).
ks_tech() {
    local t
    if [[ -z ${1:-} ]]; then return 0; fi
    t=$(printf '%s\n' "$1" | head -n 3 | ks_join ' / ') || true
    printf 'Подробности: %s\n' "$t" >&2 || true
    ks_log ERROR "Подробности: $1"
    return 0
}

ks_print_emergency() {
    printf '\nАварийное восстановление.\n' >&2 || true
    ks_emergency_text >&2 || true
    ks_log INFO "показан блок аварийного восстановления"
}

# Вопрос из /dev/tty. 0 = да, 1 = нет, 2 = нет терминала.
ks_ask() {
    local ans=""
    ks_log INFO "Вопрос: $1 [y/N]"
    if ! { printf '%s [y/N] ' "$1" >/dev/tty && IFS= read -r ans </dev/tty; } 2>/dev/null; then
        ks_error "Не удалось задать вопрос: нет терминала. Запустите с параметром -y."
        return 2
    fi
    ks_log INFO "Ответ: $ans"
    case $ans in
        y|Y|yes|Yes|YES|д|Д|да|Да|ДА) return 0 ;;
    esac
    return 1
}

# Выполнить команду, меняющую систему, и записать её в журнал (CMD).
# Вывод команды сохраняется в KS_LAST_OUT; при ошибке он пишется в журнал.
ks_run() {
    local out rc=0
    out=$("$@" 2>&1) || rc=$?
    KS_LAST_OUT=$out
    if (( rc != 0 )) && [[ -n $out ]]; then
        ks_log CMD "$* → код $rc"$'\n'"$out"
    else
        ks_log CMD "$* → код $rc"
    fi
    return "$rc"
}

# ks_tmp ИМЯ_ПЕРЕМЕННОЙ [аргументы mktemp] — временный файл, удаляется при выходе.
ks_tmp() {
    local _ks_var=$1 _ks_f
    shift
    _ks_f=$(mktemp "$@") || return 1
    KS_TMPFILES+=("$_ks_f")
    printf -v "$_ks_var" '%s' "$_ks_f"
}

# ------------------------- состояние системы -------------------------

ks_have() {
    command -v "$1" >/dev/null 2>&1
}

ks_table_exists() {
    nft list table inet "$TABLE" >/dev/null 2>&1
}

# enabled / disabled / static / masked / not-found ...
ks_unit_state() {
    local s
    s=$(systemctl is-enabled "$1" 2>/dev/null) || true
    printf '%s\n' "${s:-not-found}"
}

# Снимок состояния: $1 = «ДО»/«ПОСЛЕ», $2 = 1 для полного снимка.
ks_log_state() {
    local label=$1 full=${2:-0} prot="неизвестно (нет программы nft)" table="" en act rules="нет" out
    ks_log STATE "--- состояние $label ---"
    if ks_have nft; then
        if table=$(nft list table inet "$TABLE" 2>/dev/null); then
            prot="включена"
        else
            prot="выключена"
            table=""
        fi
    fi
    en=$(ks_unit_state "$UNIT")
    act=$(systemctl is-active "$UNIT" 2>/dev/null) || true
    if [[ -f $RULES_FILE ]]; then
        out=$(sha256sum -- "$RULES_FILE" 2>/dev/null | awk '{ print $1 }') || true
        rules="есть (sha256 $out)"
    fi
    ks_log STATE "защита: $prot; юнит: $en/${act:-unknown}; rules.nft: $rules"
    if [[ -n $table ]]; then
        ks_log STATE "содержимое таблицы защиты:"$'\n'"$table"
    fi
    if ks_have nmcli; then
        out=$(timeout 5 nmcli -t -f NAME,TYPE,DEVICE connection show --active 2>&1 | ks_join '; ') || true
        ks_log STATE "активные подключения: ${out:-нет}"
    else
        ks_log STATE "активные подключения: программы nmcli нет"
    fi
    if ks_have ip; then
        out=$(ip route show default 2>&1 | ks_join ' | ') || true
        ks_log STATE "маршруты по умолчанию: ${out:-нет}"
        out=$(ip -6 route show default 2>&1 | ks_join ' | ') || true
        ks_log STATE "маршруты по умолчанию IPv6: ${out:-нет}"
    fi
    if ks_have resolvectl; then
        out=$(timeout 5 resolvectl dns 2>&1 | ks_join ' | ') || true
        ks_log STATE "DNS: ${out:-нет}"
    fi
    if ks_have nft; then
        out=$(nft list tables 2>&1 | ks_join '; ') || true
        ks_log STATE "таблицы nftables: ${out:-нет}"
    fi
    if [[ $full == 1 ]]; then
        ks_log STATE "nftables.service: $(ks_unit_state nftables.service)"
        out=$(sed -n 's/^PRETTY_NAME=//p' /etc/os-release 2>/dev/null | tr -d '"') || true
        ks_log STATE "ОС: ${out:-?}; ядро: $(uname -r 2>/dev/null || true)"
        if ks_have nft; then
            ks_log STATE "nft: $(nft --version 2>&1 | head -n 1 || true)"
        fi
        if ks_have nmcli; then
            ks_log STATE "nmcli: $(nmcli --version 2>&1 | head -n 1 || true)"
        fi
        if ks_have nft; then
            out=$(nft list ruleset 2>&1) || true
            ks_log STATE "полный набор правил (nft list ruleset):"$'\n'"${out:-(пусто)}"
        fi
    fi
    return 0
}

# Как отработал юнит при загрузке компьютера (он сам в logs/ не пишет).
ks_log_unit_boot() {
    local out
    out=$(systemctl show -p ActiveState,Result,ExecMainStatus "$UNIT" 2>&1 | ks_join ' ') || true
    ks_log STATE "юнит $UNIT с момента загрузки: ${out:-?}"
    if ks_have journalctl; then
        out=$(journalctl -b -u "$UNIT" --no-pager -q -n 20 2>&1) || true
        ks_log STATE "журнал юнита при этой загрузке (последние 20 строк):"$'\n'"${out:-(пусто)}"
    fi
    return 0
}

# ------------------------- завершение -------------------------

ks_exit_handler() {
    local rc=$? f el
    trap '' INT TERM HUP PIPE
    trap - ERR
    set +e
    if declare -F ks_cleanup_hook >/dev/null; then
        ks_cleanup_hook "$rc"
    fi
    for f in "${KS_TMPFILES[@]}"; do
        rm -f -- "$f" 2>/dev/null
    done
    if [[ $KS_LOG_STARTED == 1 ]]; then
        ks_log_state "ПОСЛЕ" "$KS_STATE_FULL_AFTER"
        el=$(ks_elapsed)
        if (( rc == 0 )); then
            ks_log INFO "Завершено успешно (код 0), $el с"
        else
            ks_log ERROR "Завершено с ошибкой (код $rc), $el с"
            if [[ $KS_NO_DETAILS == 0 && $KS_LOG_OK == 1 ]]; then
                printf 'Подробности: %s\n' "$KS_LOG_FILE" >&2 || true
            fi
        fi
    fi
    exit "$rc"
}

ks_setup_traps() {
    trap ks_exit_handler EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap 'exit 129' HUP
    trap 'exit 141' PIPE
}

# ------------------------- выключение защиты -------------------------
# Общие шаги ./off, ./uninstall и отката setup. Нужны только nft, systemctl,
# coreutils. Идемпотентно. 0 = защита выключена полностью.
ks_disable_protection() {
    local problems=0 st
    KS_WAS_ON=0
    if ks_have nft; then
        if ks_table_exists; then
            KS_WAS_ON=1
            ks_run nft delete table inet "$TABLE" || problems=1
        fi
    elif [[ -e $RULES_FILE || $(ks_unit_state "$UNIT") == enabled* ]]; then
        ks_log ERROR "программа nft не найдена, а защита, похоже, включалась — убрать правила невозможно"
        KS_LAST_OUT="программа nft не найдена (пакет nftables)"
        problems=1
    else
        ks_log INFO "программы nft нет, защита не включалась"
    fi
    st=$(ks_unit_state "$UNIT")
    if [[ $st == enabled* ]]; then
        KS_WAS_ON=1
        ks_run systemctl disable "$UNIT" || problems=1
    fi
    if [[ $(systemctl is-active "$UNIT" 2>/dev/null) == active ]]; then
        # ExecStop у юнита нет: stop только снимает отметку «запущен».
        ks_run systemctl stop "$UNIT" || true
    fi
    if [[ -e $RULES_FILE || -L $RULES_FILE ]]; then
        KS_WAS_ON=1
        ks_run rm -f -- "$RULES_FILE" || problems=1
    fi
    if [[ -d $RULES_DIR ]]; then
        local f
        for f in "$RULES_DIR"/.rules.nft.*; do
            if [[ -e $f || -L $f ]]; then
                ks_run rm -f -- "$f" || true
            fi
        done
    fi
    if ks_have nft && ks_table_exists; then
        ks_log ERROR "таблица inet $TABLE всё ещё существует"
        problems=1
    fi
    if [[ $(ks_unit_state "$UNIT") == enabled* ]]; then
        ks_log ERROR "юнит $UNIT всё ещё включён"
        problems=1
    fi
    if [[ -e $RULES_FILE ]]; then
        ks_log ERROR "файл $RULES_FILE всё ещё существует"
        problems=1
    fi
    return "$problems"
}
KS_LIB_EOF

###############################################################################
# Поиск VPN в NetworkManager и генерация правил (on и setup).
###############################################################################
IFS= read -r -d '' KS_LIB_NM <<'KS_LIB_EOF' || true
# ===================== VPN-подключения и правила =====================
KS_VPN_NAMES=()
KS_VPN_UUIDS=()
KS_VPN_GWS=()
KS_PPPOE_NAMES=()
KS_MODEM_NAMES=()
KS_L2TP_TOTAL=0
KS_GW=""
KS_IPSEC=""
KS_SYS_NET="/sys/class/net"

ks_nm_available() {
    local r
    ks_have nmcli || return 1
    r=$(timeout 10 nmcli -t -f RUNNING general 2>/dev/null) || return 1
    [[ $r == running ]]
}

# Снять экранирование nmcli -t: «\:» → «:», «\\» → «\».
ks_nm_unescape() {
    local s=$1
    s=${s//\\\\/$'\001'}
    s=${s//\\:/:}
    s=${s//$'\001'/\\}
    printf '%s\n' "$s"
}

ks_is_ipv4() {
    local o
    [[ $1 =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
    for o in "${BASH_REMATCH[@]:1}"; do
        if [[ $o != 0 && $o == 0* ]]; then return 1; fi
        if (( 10#$o > 255 )); then return 1; fi
    done
    return 0
}

# Только значения gateway и ipsec-enabled из vpn.data. Трассировка на это время
# выключена, остальное содержимое vpn.data никуда не сохраняется и не выводится.
ks_nm_gateway() {
    local had_x=0 out
    if [[ $- == *x* ]]; then had_x=1; fi
    set +x
    out=$(timeout 10 nmcli -g vpn.data connection show "$1" 2>/dev/null | awk '
        function val(p, key) {
            sub("^[ \t]*" key "[ \t]*=[ \t]*", "", p)
            sub(/[ \t]+$/, "", p)
            return p
        }
        {
            n = split($0, parts, /, /)
            for (i = 1; i <= n; i++) {
                p = parts[i]
                if (!fgw && p ~ /^[ \t]*gateway[ \t]*=/) { gw = val(p, "gateway"); fgw = 1 }
                if (!fip && p ~ /^[ \t]*ipsec-enabled[ \t]*=/) { ip = val(p, "ipsec-enabled"); fip = 1 }
            }
        }
        END { print gw "|" ip }') || out=""
    KS_GW=${out%%|*}
    KS_IPSEC=${out#*|}
    if [[ $out != *"|"* ]]; then KS_IPSEC=""; fi
    if (( had_x )); then set -x; fi
    return 0
}

# Адрес сервера не может быть служебным: 0.x, 127.x (сам компьютер), 224+ (групповые).
ks_gw_usable() {
    local first=${1%%.*}
    (( 10#$first != 0 && 10#$first != 127 && 10#$first < 224 ))
}

# Сетевые соединения типа ppp (такие создаёт и VPN L2TP) — имена через пробел.
ks_ppp_ifaces() {
    local f t
    for f in "$KS_SYS_NET"/*/type; do
        [[ -r $f ]] || continue
        t=$(<"$f") || continue
        if [[ $t == 512 ]]; then
            f=${f%/type}
            printf '%s\n' "${f##*/}"
        fi
    done
    return 0
}

# Число активных VPN-подключений любого типа, в том числе ещё подключающихся.
ks_active_vpn_count() {
    local out
    out=$(timeout 10 nmcli -t -f TYPE connection show --active 2>/dev/null) || out=""
    grep -c '^vpn$' <<<"$out" || true
}

# Предупредить, если соединений ppp больше, чем активных VPN: значит, есть чужое
# (модем, PPPoE вне NetworkManager), и правило «ppp*» пропускает через него интернет
# мимо VPN. Ничего не блокирует.
ks_warn_foreign_ppp() {
    local -a ifs
    local nvpn
    mapfile -t ifs < <(ks_ppp_ifaces)
    nvpn=$(ks_active_vpn_count)
    ks_log INFO "соединения ppp: ${ifs[*]:-нет}; активных VPN: $nvpn"
    if (( ${#ifs[@]} > nvpn )); then
        ks_warn "Соединений вида ppp (${ifs[*]}) больше, чем включённых VPN. Если среди них модем или другое подключение к интернету, интернет через него идёт мимо VPN, и защита это не перекрывает. Если VPN прямо сейчас подключается, это предупреждение можно не учитывать."
    fi
    return 0
}

# Все L2TP-подключения (не только активные) и адреса их серверов.
ks_nm_scan() {
    local list line name uuid type stype
    KS_VPN_NAMES=()
    KS_VPN_UUIDS=()
    KS_VPN_GWS=()
    KS_PPPOE_NAMES=()
    KS_MODEM_NAMES=()
    KS_L2TP_TOTAL=0
    if ! list=$(timeout 20 nmcli -t -f NAME,UUID,TYPE connection show 2>/dev/null); then
        KS_LAST_OUT="nmcli connection show завершилась с ошибкой"
        return 1
    fi
    while IFS= read -r line; do
        if [[ -z $line ]]; then continue; fi
        if [[ $line =~ ^(.*):([0-9A-Fa-f-]{36}):([^:]*)$ ]]; then
            name=${BASH_REMATCH[1]}
            uuid=${BASH_REMATCH[2]}
            type=${BASH_REMATCH[3]}
        else
            ks_log WARN "не удалось разобрать строку списка подключений"
            continue
        fi
        name=$(ks_nm_unescape "$name")
        case $type in
            pppoe)
                KS_PPPOE_NAMES+=("$name")
                ks_log INFO "найдено подключение PPPoE: $name"
                continue
                ;;
            gsm|cdma|bluetooth)
                KS_MODEM_NAMES+=("$name")
                ks_log INFO "найдено подключение через модем: $name ($type)"
                continue
                ;;
            vpn) ;;
            *)
                ks_log INFO "пропущено: $name ($type) — не L2TP"
                continue
                ;;
        esac
        stype=$(timeout 10 nmcli -g vpn.service-type connection show "$uuid" 2>/dev/null) || stype=""
        if [[ $stype != org.freedesktop.NetworkManager.l2tp ]]; then
            ks_log INFO "пропущено: $name (vpn/${stype##*.}) — не L2TP"
            continue
        fi
        KS_L2TP_TOTAL=$(( KS_L2TP_TOTAL + 1 ))
        ks_nm_gateway "$uuid"
        if ks_is_ipv4 "$KS_GW" && ks_gw_usable "$KS_GW"; then
            KS_VPN_NAMES+=("$name")
            KS_VPN_UUIDS+=("$uuid")
            KS_VPN_GWS+=("$KS_GW")
            ks_log INFO "Найден VPN: $name (l2tp), сервер $KS_GW, IPsec: ${KS_IPSEC:-не указан}"
            if [[ $KS_IPSEC != yes ]]; then
                ks_warn "VPN-подключение «$name» работает без шифрования (IPsec выключен). Защита от утечек работает, но провайдер может видеть, какие сайты вы открываете. Если сервер поддерживает IPsec, включите его в настройках VPN."
            fi
        elif ks_is_ipv4 "$KS_GW"; then
            ks_warn "VPN-подключение «$name»: адрес сервера $KS_GW служебный, так не бывает — такое подключение будет пропущено."
        elif [[ -z $KS_GW ]]; then
            ks_warn "VPN-подключение «$name»: не указан адрес сервера — такое подключение не поддерживается и будет пропущено."
        else
            ks_warn "VPN-подключение «$name»: адрес сервера записан именем, а не цифрами — такое подключение не поддерживается и будет пропущено."
        fi
    done <<<"$list"
    KS_GW=""
    KS_IPSEC=""
    return 0
}

# Имена найденных L2TP-подключений, которые сейчас подключены.
ks_vpn_connected_names() {
    local line u st i
    while IFS= read -r line; do
        u=${line%%:*}
        st=${line#*:}
        if [[ $st != activated ]]; then continue; fi
        for i in "${!KS_VPN_UUIDS[@]}"; do
            if [[ ${KS_VPN_UUIDS[i]} == "$u" ]]; then
                printf '%s\n' "${KS_VPN_NAMES[i]}"
            fi
        done
    done < <(timeout 10 nmcli -t -f UUID,STATE connection show --active 2>/dev/null || true)
    return 0
}

# Файл правил nftables (docs/DESIGN.md, раздел 6). Аргументы — IPv4-адреса серверов.
# Учитывает ALLOW_LAN, ALLOW_INBOUND, BLOCK_FORWARD.
ks_gen_rules() {
    local servers lan4 lan6
    servers=$(printf '%s\n' "$@" | sort -u | ks_join ', ')
    lan4="10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16"
    lan6="fc00::/7, fe80::/10"
    printf '%s\n' "# VPN kill switch: правила «интернет только через VPN»."
    printf '%s\n' "# Файл создаёт программа ./on. Не редактируйте его вручную."
    printf '%s\n' "#"
    ks_emergency_text | sed 's/^/# /; s/ $//'
    cat <<EOF

table inet $TABLE
delete table inet $TABLE

table inet $TABLE {
    # адреса серверов всех VPN-подключений L2TP
    set vpn_servers {
        type ipv4_addr
        elements = { $servers }
    }

    chain output {
        type filter hook output priority $KS_PRIORITY; policy drop;

        oifname "lo" accept

        # туннель L2TP (pppd создаёт ppp0, ppp1, ...)
        oifname "ppp*" accept

        # VPN-сервер: только само подключение VPN (IPsec: UDP 500, 4500, ESP; L2TP: UDP 1701).
        # Остальное к серверу (например, DNS по его внешнему адресу) шло бы мимо туннеля.
        ip daddr @vpn_servers udp dport { 500, 4500, 1701 } accept
        ip daddr @vpn_servers meta l4proto esp accept

        # получение адреса от роутера (DHCP)
        udp sport 68 udp dport 67 accept
        udp sport 546 udp dport 547 accept

        # служебный IPv6 локального сегмента (обнаружение соседей и роутера)
        icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept
EOF
    if [[ $ALLOW_INBOUND == yes ]]; then
        cat <<'EOF'

        # ответы на соединения, открытые К этому компьютеру
        ct direction reply accept
EOF
    fi
    if [[ $ALLOW_LAN == yes ]]; then
        cat <<EOF

        # домашняя сеть; DNS через роутер закрыт, иначе запросы шли бы мимо VPN
        ip daddr { $lan4 } udp dport { 53, 853 } drop
        ip daddr { $lan4 } tcp dport { 53, 853 } drop
        ip6 daddr { $lan6 } udp dport { 53, 853 } drop
        ip6 daddr { $lan6 } tcp dport { 53, 853 } drop
        # групповые адреса только локальные: 224.0.0.x (mDNS, IGMP) и 239.x (SSDP, DLNA)
        ip daddr { $lan4, 224.0.0.0/24, 239.0.0.0/8, 255.255.255.255 } accept
        ip6 daddr { $lan6, ff02::/16 } accept
EOF
    fi
    printf '%s\n' "    }"
    if [[ $BLOCK_FORWARD == yes ]]; then
        cat <<'EOF'

    # трафик контейнеров и виртуальных машин — только через VPN
    chain forward {
        type filter hook forward priority -200; policy drop;
        oifname "ppp*" accept
        iifname "ppp*" accept
        iifname "docker0" oifname "docker0" accept
        iifname "br-*" oifname "br-*" accept
        iifname "virbr*" oifname "virbr*" accept
EOF
        if [[ $ALLOW_LAN == yes ]]; then
            cat <<EOF
        # DNS через роутер закрыт и для контейнеров
        ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } meta l4proto { tcp, udp } th dport { 53, 853 } drop
        ip6 daddr { $lan6 } meta l4proto { tcp, udp } th dport { 53, 853 } drop
        ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } accept
        ip6 daddr { $lan6 } accept
EOF
        fi
        printf '%s\n' "    }"
    fi
    printf '%s\n' "}"
}
KS_LIB_EOF

###############################################################################
# Откат по манифесту (uninstall и сбой setup).
###############################################################################
IFS= read -r -d '' KS_LIB_ROLLBACK <<'KS_LIB_EOF' || true
# ============================ откат ============================
KS_KEPT_PACKAGES=()

# Откат по backup/manifest в обратном порядке. Файлы в папке проекта
# (on, off, uninstall) здесь не удаляются — это делает вызывающий код.
# 0 = всё откатилось без проблем.
# $2 = setup | uninstall. В режиме uninstall nftables.service не трогается:
# setup сразу вернул его состояние после установки пакета, значит отличие
# сделал сам пользователь позже.
ks_rollback_manifest() {
    local manifest=$1 mode=${2:-uninstall} problems=0 mdir="" i type a b cur
    local -a lines
    KS_KEPT_PACKAGES=()
    if ! mapfile -t lines <"$manifest"; then
        ks_log ROLLBACK "не удалось прочитать $manifest"
        return 1
    fi
    for i in "${!lines[@]}"; do
        IFS=$'\t' read -r type a b <<<"${lines[i]}" || true
        if [[ $type == DIR ]]; then mdir=$a; fi
    done

    ks_log ROLLBACK "шаг: выключить защиту"
    if ks_disable_protection; then
        ks_log ROLLBACK "защита выключена → ок"
    else
        ks_log ROLLBACK "защита выключена не полностью → ошибка"
        problems=1
    fi

    for (( i = ${#lines[@]} - 1; i >= 0; i-- )); do
        type="" a="" b=""
        IFS=$'\t' read -r type a b <<<"${lines[i]}" || true
        case $type in
            FILE_CREATED)
                if [[ -n $mdir && $a == "$mdir"/* ]]; then
                    ks_log ROLLBACK "файл в папке проекта $a — удаляется в конце"
                elif [[ $a == "$UNIT_FILE" ]]; then
                    ks_log ROLLBACK "шаг: удалить $a"
                    if [[ $(ks_unit_state "$UNIT") == enabled* ]]; then
                        ks_run systemctl disable "$UNIT" || problems=1
                    fi
                    if [[ -e $a || -L $a ]]; then
                        if ks_run rm -f -- "$a"; then
                            ks_log ROLLBACK "удалён $a → ок"
                        else
                            ks_log ROLLBACK "удалить $a не удалось → ошибка"
                            problems=1
                        fi
                    else
                        ks_log ROLLBACK "$a уже отсутствует → ок"
                    fi
                else
                    ks_log ROLLBACK "неизвестный файл в манифесте, не трогаю: $a"
                fi
                ;;
            DIR_CREATED)
                if [[ $a == "$RULES_DIR" ]]; then
                    ks_log ROLLBACK "шаг: удалить папку $a"
                    if [[ -e $a || -L $a ]]; then
                        if ks_run rm -rf -- "$a"; then
                            ks_log ROLLBACK "удалена $a → ок"
                        else
                            ks_log ROLLBACK "удалить $a не удалось → ошибка"
                            problems=1
                        fi
                    else
                        ks_log ROLLBACK "$a уже отсутствует → ок"
                    fi
                else
                    ks_log ROLLBACK "неизвестная папка в манифесте, не трогаю: $a"
                fi
                ;;
            UNIT_STATE)
                if [[ $a != nftables.service ]]; then
                    ks_log ROLLBACK "неизвестный юнит в манифесте, не трогаю: $a"
                    continue
                fi
                cur=$(ks_unit_state "$a")
                if [[ $mode != setup ]]; then
                    ks_log ROLLBACK "$a: было $b, сейчас $cur — не трогаю (изменения после установки сделаны не этим скриптом)"
                elif [[ $b == enabled && $cur == disabled ]]; then
                    ks_log ROLLBACK "шаг: $a был включён — включаю обратно"
                    ks_run systemctl enable "$a" || problems=1
                elif [[ ($b == disabled || $b == not-found) && $cur == enabled ]]; then
                    ks_log ROLLBACK "шаг: $a был выключен — выключаю обратно"
                    ks_run systemctl disable "$a" || problems=1
                else
                    ks_log ROLLBACK "$a: было $b, сейчас $cur — без изменений"
                fi
                ;;
            PACKAGE)
                KS_KEPT_PACKAGES+=("$a")
                ks_log ROLLBACK "пакет $a не удаляется"
                ;;
            VERSION|DATE|DIR|"") ;;
            *)
                ks_log ROLLBACK "неизвестная запись манифеста: $type"
                ;;
        esac
    done

    if ks_run systemctl daemon-reload; then
        ks_log ROLLBACK "systemctl daemon-reload → ок"
    else
        ks_log ROLLBACK "systemctl daemon-reload → ошибка"
        problems=1
    fi
    return "$problems"
}

# Список того, что осталось после отката. Пусто = всё чисто.
ks_leftovers() {
    if ks_have nft && ks_table_exists; then
        printf '%s\n' "  • в системе остались правила защиты (таблица inet $TABLE)"
    fi
    if [[ -e $UNIT_FILE || -L $UNIT_FILE ]]; then
        printf '%s\n' "  • остался системный файл $UNIT_FILE"
    fi
    if [[ $(ks_unit_state "$UNIT") == enabled* ]]; then
        printf '%s\n' "  • защита всё ещё включается при загрузке ($UNIT)"
    fi
    if [[ -e $RULES_DIR || -L $RULES_DIR ]]; then
        printf '%s\n' "  • осталась папка $RULES_DIR"
    fi
    return 0
}
KS_LIB_EOF

###############################################################################
# Тело ./on
###############################################################################
IFS= read -r -d '' KS_BODY_ON <<'KS_LIB_EOF' || true
# ============================== on ==============================
ON_HAD_TABLE=0
ON_HAD_RULES=0
ON_PREV_TABLE=""
ON_PREV_RULES="$RULES_DIR/.rules.nft.prev.$$"
ON_PREV_UNIT=""
ON_CHANGING=0
ON_DONE=0

# Вызывается из ks_exit_handler: если ./on прервали посреди изменений
# (Ctrl-C, закрытие терминала), вернуть прежнее состояние.
ks_cleanup_hook() {
    local rc=$1
    if (( rc == 0 || ON_CHANGING == 0 || ON_DONE == 1 )); then return 0; fi
    ON_CHANGING=0
    ks_log ERROR "работа прервана (код $rc) во время изменений"
    if on_restore; then
        ks_error "Работа ./on прервана. Защита осталась в прежнем состоянии."
    else
        ks_error "Работа ./on прервана, вернуть прежнее состояние полностью не удалось."
        ks_error "Чтобы вернуть обычный интернет, выполните ./off"
        ks_print_emergency
    fi
    return 0
}

on_usage() {
    cat <<'EOT'
Использование:
  ./on          включить защиту: интернет только через VPN
  ./on --check  только проверить, что защиту можно включить (ничего не меняет)
EOT
}

# Ошибка до каких-либо изменений.
on_fail() {
    ks_error "$1"
    if [[ -n ${2:-} ]]; then ks_tech "$2"; fi
    exit 1
}

# Вернуть то, что было до запуска. 0 = удалось.
on_restore() {
    local ok=0 f
    ks_log ROLLBACK "возвращаю состояние, которое было до запуска"
    if (( ON_HAD_RULES )); then
        ks_run mv -f -- "$ON_PREV_RULES" "$RULES_FILE" || ok=1
    else
        ks_run rm -f -- "$RULES_FILE" || ok=1
    fi
    if (( ON_HAD_TABLE )); then
        if ks_tmp f; then
            {
                printf 'table inet %s\ndelete table inet %s\n' "$TABLE" "$TABLE"
                cat -- "$ON_PREV_TABLE"
            } >"$f" && ks_run nft -f "$f" || ok=1
        else
            ok=1
        fi
    elif ks_table_exists; then
        ks_run nft delete table inet "$TABLE" || ok=1
    fi
    if [[ $ON_PREV_UNIT != enabled* && $(ks_unit_state "$UNIT") == enabled* ]]; then
        ks_run systemctl disable "$UNIT" || ok=1
    fi
    if (( ok == 0 )); then
        ks_log ROLLBACK "прежнее состояние восстановлено → ок"
    else
        ks_log ROLLBACK "прежнее состояние восстановлено не полностью → ошибка"
    fi
    return "$ok"
}

# Ошибка после начала изменений: откатить и выйти.
on_fail_after_change() {
    local tech=$KS_LAST_OUT
    ON_CHANGING=0
    if on_restore; then
        ks_error "$1 Защита осталась в прежнем состоянии."
        ks_tech "$tech"
    else
        ks_error "$1 Вернуть прежнее состояние полностью не удалось."
        ks_tech "$tech"
        ks_error "Чтобы вернуть обычный интернет, выполните ./off"
        ks_print_emergency
    fi
    exit 1
}

main() {
    local check=0 arg tmp new servers
    local -a connected
    ks_init_paths "$0"
    for arg in "$@"; do
        case $arg in
            --check) check=1 ;;
            -h|--help) on_usage; return 0 ;;
            *)
                printf 'Неизвестный параметр: %s\n' "$arg" >&2
                on_usage >&2
                return 2
                ;;
        esac
    done
    ks_elevate "$@"
    ks_setup_traps
    ks_log_init
    ks_log_start "$@"
    ks_log_state "ДО" || true
    ks_log_unit_boot || true

    if ! ks_have nft; then
        on_fail "Не найдена программа nft (пакет nftables). Защита не изменена."
    fi
    if ! ks_nm_available; then
        on_fail "Не удалось получить список VPN-подключений: NetworkManager не отвечает. Защита не изменена."
    fi
    if ! ks_nm_scan; then
        on_fail "Не удалось получить список VPN-подключений. Защита не изменена." "$KS_LAST_OUT"
    fi
    if (( ${#KS_VPN_GWS[@]} == 0 )); then
        if (( KS_L2TP_TOTAL == 0 )); then
            on_fail "Не найдено VPN-подключение L2TP. Защита не изменена."
        fi
        on_fail "Ни у одного VPN-подключения L2TP адрес сервера не записан цифрами. Защита не изменена."
    fi
    servers=$(printf '%s\n' "${KS_VPN_GWS[@]}" | sort -u | ks_join ', ')
    ks_warn_foreign_ppp

    ks_tmp tmp
    ks_gen_rules "${KS_VPN_GWS[@]}" >"$tmp"
    if ! ks_run nft -c -f "$tmp"; then
        on_fail "Не удалось подготовить правила защиты. Защита не изменена." "$KS_LAST_OUT"
    fi
    if (( check )); then
        ks_say "Проверка пройдена: защиту можно включить. Ничего не изменено."
        ks_say "Подробности: VPN-серверы: $servers; правила приняты (nft -c)."
        return 0
    fi

    if [[ ! -f $UNIT_FILE ]]; then
        on_fail "Установка повреждена: нет файла $UNIT_FILE. Запустите ./uninstall, затем ./setup.sh. Защита не изменена."
    fi
    if [[ ! -d $RULES_DIR ]]; then
        on_fail "Установка повреждена: нет папки $RULES_DIR. Запустите ./uninstall, затем ./setup.sh. Защита не изменена."
    fi

    # Запомнить состояние до изменений.
    ON_PREV_UNIT=$(ks_unit_state "$UNIT")
    ks_tmp ON_PREV_TABLE
    if nft list table inet "$TABLE" >"$ON_PREV_TABLE" 2>/dev/null; then
        ON_HAD_TABLE=1
    fi
    if [[ -f $RULES_FILE ]]; then
        ks_run cp -p -- "$RULES_FILE" "$ON_PREV_RULES" ||
            on_fail "Не удалось сохранить прежние правила. Защита не изменена." "$KS_LAST_OUT"
        ON_HAD_RULES=1
    fi
    ON_CHANGING=1

    # Атомарная запись файла правил: временный файл → mv.
    ks_tmp new -- "$RULES_DIR/.rules.nft.new.XXXXXX"
    if ! { ks_run cp -- "$tmp" "$new" &&
           ks_run chown root:root -- "$new" &&
           ks_run chmod 0600 -- "$new" &&
           ks_run mv -f -- "$new" "$RULES_FILE"; }; then
        on_fail_after_change "Не удалось записать файл правил."
    fi

    # Применение одной транзакцией.
    if ! ks_run nft -f "$RULES_FILE"; then
        on_fail_after_change "Не удалось включить защиту."
    fi
    if ! ks_run systemctl enable "$UNIT"; then
        on_fail_after_change "Не удалось сохранить защиту для следующих загрузок компьютера."
    fi
    if ! ks_table_exists; then
        on_fail_after_change "Правила защиты не появились после включения."
    fi
    ON_DONE=1
    if (( ON_HAD_RULES )); then
        ks_run rm -f -- "$ON_PREV_RULES" || true
    fi
    # Отметить юнит запущенным, чтобы PartOf=nftables.service срабатывал и до
    # перезагрузки (правила уже применены, повторная загрузка того же файла безопасна).
    if [[ $(systemctl is-active "$UNIT" 2>/dev/null) != active ]]; then
        ks_run systemctl start "$UNIT" ||
            ks_log WARN "systemctl start $UNIT не удался; защита включена, при перезагрузке восстановится"
    fi

    mapfile -t connected < <(ks_vpn_connected_names)
    if (( ${#connected[@]} > 0 )); then
        ks_say "Защита включена. Интернет работает только через VPN."
        ks_say "Если VPN отключится, интернет пропадёт. Обычный интернет: ./off"
    else
        ks_say "Защита включена. Сейчас VPN выключен, поэтому интернета нет."
        ks_say "Включите VPN кнопкой в системе. Обычный интернет: ./off"
    fi
    return 0
}
KS_LIB_EOF

###############################################################################
# Тело ./off
###############################################################################
IFS= read -r -d '' KS_BODY_OFF <<'KS_LIB_EOF' || true
# ============================== off ==============================
off_usage() {
    cat <<'EOT'
Использование:
  ./off   выключить защиту: интернет работает как обычно
EOT
}

main() {
    local arg
    ks_init_paths "$0"
    for arg in "$@"; do
        case $arg in
            -h|--help) off_usage; return 0 ;;
            *)
                printf 'Неизвестный параметр: %s\n' "$arg" >&2
                off_usage >&2
                return 2
                ;;
        esac
    done
    ks_elevate "$@"
    ks_setup_traps
    ks_log_init
    ks_log_start "$@"
    ks_log_state "ДО" || true
    ks_log_unit_boot || true

    if ! ks_disable_protection; then
        ks_error "Не удалось полностью выключить защиту."
        ks_tech "$KS_LAST_OUT"
        ks_print_emergency
        exit 1
    fi
    if (( KS_WAS_ON )); then
        ks_say "Защита выключена. Интернет работает как обычно."
    else
        ks_say "Защита уже выключена. Интернет работает как обычно."
    fi
    return 0
}
KS_LIB_EOF

###############################################################################
# Тело ./uninstall
###############################################################################
IFS= read -r -d '' KS_BODY_UNINSTALL <<'KS_LIB_EOF' || true
# ============================ uninstall ============================
uninstall_usage() {
    cat <<'EOT'
Использование:
  ./uninstall      убрать всё, что сделал setup.sh, и вернуть как было (спросит подтверждение)
  ./uninstall -y   то же без вопроса
EOT
}

main() {
    local yes=0 arg manifest problems f rc=0 rb_ok=1
    ks_init_paths "$0"
    for arg in "$@"; do
        case $arg in
            -y|--yes) yes=1 ;;
            -h|--help) uninstall_usage; return 0 ;;
            *)
                printf 'Неизвестный параметр: %s\n' "$arg" >&2
                uninstall_usage >&2
                return 2
                ;;
        esac
    done
    ks_elevate "$@"
    ks_setup_traps
    ks_log_init
    KS_STATE_FULL_AFTER=1
    ks_log_start "$@"
    ks_log_state "ДО" || true

    manifest="$KS_DIR/backup/manifest"
    if [[ ! -f $manifest ]]; then
        ks_error "Не найден файл backup/manifest — неизвестно, что нужно откатывать. Ничего не изменено."
        exit 1
    fi
    if (( yes == 0 )); then
        ks_say "Будет выключена защита и удалено всё, что установил setup.sh."
        ks_say "Установленные программы останутся."
        ks_ask "Продолжить?" || rc=$?
        if (( rc == 1 )); then
            KS_NO_DETAILS=1
            ks_say "Отменено. Ничего не изменено."
            exit 1
        elif (( rc != 0 )); then
            exit 1
        fi
    fi

    ks_log ROLLBACK "начало удаления по $manifest"
    if ! ks_rollback_manifest "$manifest" uninstall; then
        ks_log ROLLBACK "откат завершился с ошибками"
        rb_ok=0
    fi
    if (( ${#KS_KEPT_PACKAGES[@]} > 0 )); then
        ks_say "Оставлены установленные программы: ${KS_KEPT_PACKAGES[*]}"
    fi

    problems=$(ks_leftovers)
    if (( rb_ok == 0 )) && [[ -z $problems ]]; then
        problems="  • некоторые шаги отката не удались (они перечислены в журнале)"
    fi
    if [[ -n $problems ]]; then
        ks_error "Не всё удалось вернуть как было:"
        ks_error "$problems"
        ks_error "Файлы в этой папке оставлены, можно запустить ./uninstall ещё раз."
        ks_print_emergency
        exit 1
    fi

    for f in on off; do
        if [[ -e $KS_DIR/$f || -L $KS_DIR/$f ]]; then
            ks_run rm -f -- "$KS_DIR/$f" || ks_warn "Не удалось удалить файл $f."
        fi
    done
    if [[ -e $KS_DIR/backup || -L $KS_DIR/backup ]]; then
        ks_run rm -rf -- "$KS_DIR/backup" || ks_warn "Не удалось удалить папку backup."
    fi
    ks_run rm -f -- "$KS_SELF" || ks_warn "Не удалось удалить файл uninstall."
    ks_say "Всё возвращено как было до установки."
    if [[ $KS_LOG_OK == 1 ]]; then
        ks_say "Журнал оставлен в папке logs/ — её можно удалить в любой момент."
    fi
    return 0
}
KS_LIB_EOF

eval "$KS_LIB_COMMON"
eval "$KS_LIB_NM"
eval "$KS_LIB_ROLLBACK"

###############################################################################
# setup.sh
###############################################################################
# Приоритет цепочки output. -199: сразу ПОСЛЕ conntrack (-200), иначе при
# равном приоритете правило «ct direction reply» может не видеть соединение.
KS_PRIORITY="-199"

ALLOW_LAN=yes
ALLOW_INBOUND=no     # с версии 2; было yes — см. CHANGELOG.md
BLOCK_FORWARD=yes

SETUP_CHECK=0
SETUP_YES=0
SETUP_STEP="проверки"
SETUP_INSTALL_STARTED=0
SETUP_INSTALL_DONE=0
SETUP_BACKUP=""
SETUP_BACKUP_CREATED=0
SETUP_MANIFEST=""
SETUP_LOCAL_CREATED=()
SETUP_NEED_NFT=0
SETUP_ERR_RC=""
SETUP_ERR_LINE=""
SETUP_ERR_CMD=""

setup_usage() {
    cat <<'EOT'
Использование:
  ./setup.sh            проверить систему, показать план, спросить и установить
  ./setup.sh --check    только проверить систему и показать план (ничего не меняет)
  ./setup.sh -y         установить без вопросов

Для опытных пользователей (обычно не нужно):
  --no-lan              при включённой защите запретить и домашнюю сеть (принтер, роутер)
  --allow-inbound       разрешить ответы на подключения из интернета к этому компьютеру
                        мимо VPN (по умолчанию запрещены; --no-inbound — то же, что умолчание)
  --no-block-forward    не блокировать трафик контейнеров и виртуальных машин
EOT
}

# «СТОП»: понятная причина, в системе ничего не изменено.
setup_stop() {
    ks_error "$1"
    if [[ -n ${2:-} ]]; then ks_tech "$2"; fi
    ks_error "Установка остановлена. В системе ничего не изменено."
    exit 1
}

setup_on_err() {
    local rc=$1 line=$2 cmd=$3
    if (( BASH_SUBSHELL > 0 )); then return 0; fi
    if [[ -z $SETUP_ERR_CMD ]]; then
        SETUP_ERR_RC=$rc
        SETUP_ERR_LINE=$line
        SETUP_ERR_CMD=$cmd
    fi
    return 0
}

# Вызывается из ks_exit_handler: при сбое установки — откат по манифесту.
ks_cleanup_hook() {
    local rc=$1 problems=0 f
    if (( rc == 0 || SETUP_INSTALL_STARTED == 0 || SETUP_INSTALL_DONE == 1 )); then
        return 0
    fi
    ks_log ERROR "Сбой на шаге «$SETUP_STEP»: команда «${SETUP_ERR_CMD:-?}» (строка ${SETUP_ERR_LINE:-?}), код ${SETUP_ERR_RC:-$rc}"
    if [[ -n $KS_LAST_OUT ]]; then
        ks_log ERROR "вывод последней команды:"$'\n'"$KS_LAST_OUT"
    fi
    # Сначала откат, потом сообщения: вывод может быть уже закрыт.
    ks_log ROLLBACK "начало отката установки"
    if [[ -n $SETUP_MANIFEST && -f $SETUP_MANIFEST ]]; then
        ks_rollback_manifest "$SETUP_MANIFEST" setup || problems=1
    fi
    if [[ -n $(ks_leftovers) ]]; then
        problems=1
    fi
    if (( problems == 0 )); then
        for f in "${SETUP_LOCAL_CREATED[@]}"; do
            if [[ -e $f || -L $f ]]; then
                ks_run rm -f -- "$f" || problems=1
            fi
        done
        if (( SETUP_BACKUP_CREATED )); then
            ks_run rm -rf -- "$SETUP_BACKUP" || problems=1
        fi
    fi
    KS_NO_DETAILS=1
    if (( problems == 0 )); then
        ks_log ROLLBACK "откат завершён → ок"
        ks_error "Установка не удалась, все изменения отменены. Подробности: $KS_LOG_FILE"
    else
        ks_log ROLLBACK "откат завершён с ошибками"
        ks_error "Установка не удалась, и часть изменений отменить не получилось."
        ks_error "$(ks_leftovers)"
        if [[ -x $KS_DIR/uninstall ]]; then
            ks_error "Попробуйте запустить ./uninstall"
        fi
        ks_print_emergency
        ks_error "Подробности: $KS_LOG_FILE"
    fi
    return 0
}

setup_manifest_add() {
    local line
    printf -v line '%s\t' "$@"
    line=${line%$'\t'}
    printf '%s\n' "$line" >>"$SETUP_MANIFEST"
    ks_log INFO "манифест: ${line//$'\t'/ }"
}

# setup_install_file ПУТЬ ПРАВА КОМАНДА [аргументы]: вывод команды атомарно
# записывается в файл root:root. Генерация идёт без трассировки (иначе в trace/
# попадал бы весь текст библиотек).
# Временный файл лежит рядом с целью, то есть, возможно, в папке пользователя. Его
# могли подменить ссылкой на системный файл, поэтому он открывается дозаписью (без
# обрезки), проверяется через ks_fd_check (тот самый пустой файл root) и только потом
# заполняется; права меняются через открытый дескриптор, а не по имени.
setup_install_file() {
    local had_x=0 rc=0
    if [[ $- == *x* ]]; then had_x=1; set +x; fi
    setup_install_file_quiet "$@" || rc=$?
    if (( had_x )); then set -x; fi
    return "$rc"
}

# Без трассировки и без set -e (вызывается через ||): каждая ошибка проверяется явно.
setup_install_file_quiet() {
    local path=$1 mode=$2 tmp="" content nlines fd st
    shift 2
    KS_LAST_OUT=""
    if ! ks_tmp tmp -- "$(dirname -- "$path")/.ks-new.XXXXXX"; then
        KS_LAST_OUT="не удалось создать временный файл рядом с $path"
        ks_log CMD "запись файла $path → ошибка"
        return 1
    fi
    if ! content=$("$@"); then
        KS_LAST_OUT="не удалось сгенерировать содержимое $path"
        ks_log CMD "запись файла $path → ошибка"
        return 1
    fi
    nlines=$(printf '%s\n' "$content" | wc -l)
    if ! { exec {fd}>>"$tmp"; } 2>/dev/null; then
        KS_LAST_OUT="не удалось открыть временный файл $tmp"
        ks_log CMD "запись файла $path → ошибка"
        return 1
    fi
    st=$(ks_fd_check "$fd" "$tmp") || st="?"
    if [[ $st != "0|0" ]]; then
        exec {fd}>&-
        KS_LAST_OUT="временный файл $tmp подменён (ожидался пустой файл root, получено: $st)"
        ks_log CMD "запись файла $path → ошибка"
        return 1
    fi
    if ! { printf '%s\n' "$content" >&"$fd"; } 2>/dev/null; then
        exec {fd}>&-
        KS_LAST_OUT="не удалось записать временный файл $tmp"
        ks_log CMD "запись файла $path → ошибка"
        return 1
    fi
    ks_log CMD "запись файла $tmp ($nlines строк) → код 0"
    # группа может быть не root, если у папки стоит setgid
    if ! { ks_run chown root:root -- "/proc/self/fd/$fd" &&
           ks_run chmod "$mode" -- "/proc/self/fd/$fd"; }; then
        exec {fd}>&-
        return 1
    fi
    exec {fd}>&-
    ks_run mv -f -- "$tmp" "$path"
}

# ------------------------- генерация файлов -------------------------

setup_gen_header() {  # $1 имя, $2 описание
    printf '#!/bin/bash\n'
    printf '# VPN kill switch — %s\n' "$2"
    printf '# Создан программой setup.sh (версия %s) %s.\n' "$KS_VERSION" "$(date '+%F %T')"
    printf '# Не редактируйте вручную: для изменения запустите ./uninstall, затем ./setup.sh.\n'
    printf '#\n'
    ks_emergency_text | sed 's/^/# /; s/ $//'
    printf '\nset -euo pipefail\numask 022\n'
    printf 'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\nexport PATH\n\n'
    printf 'KS_SCRIPT=%q\n' "$1"
    printf 'KS_VERSION=%q\n' "$KS_VERSION"
    printf 'TABLE=%q\n' "$TABLE"
    printf 'RULES_DIR=%q\n' "$RULES_DIR"
    printf 'RULES_FILE=%q\n' "$RULES_FILE"
    printf 'UNIT=%q\n' "$UNIT"
    printf 'UNIT_FILE=%q\n' "$UNIT_FILE"
}

setup_gen_script() {  # $1 = on | off | uninstall
    case $1 in
        on)
            setup_gen_header on "включить защиту: интернет только через VPN"
            printf '\n# Настройки (подставлены setup.sh)\n'
            printf 'ALLOW_LAN=%s          # домашняя сеть: принтер, роутер, NAS\n' "$ALLOW_LAN"
            printf 'ALLOW_INBOUND=%s      # ответы на подключения, которые открыли к этому компьютеру\n' "$ALLOW_INBOUND"
            printf 'BLOCK_FORWARD=%s      # трафик контейнеров/VM только через VPN\n' "$BLOCK_FORWARD"
            printf 'KS_PRIORITY=%q\n\n' "$KS_PRIORITY"
            printf '%s\n%s\n%s\n' "$KS_LIB_COMMON" "$KS_LIB_NM" "$KS_BODY_ON"
            ;;
        off)
            setup_gen_header off "выключить защиту: интернет работает как обычно"
            printf '\n%s\n%s\n' "$KS_LIB_COMMON" "$KS_BODY_OFF"
            ;;
        uninstall)
            setup_gen_header uninstall "убрать всё, что сделал setup.sh, и вернуть как было"
            printf '\n%s\n%s\n%s\n' "$KS_LIB_COMMON" "$KS_LIB_ROLLBACK" "$KS_BODY_UNINSTALL"
            ;;
        *) return 1 ;;
    esac
    printf '%s\n' 'main "$@"' 'exit $?'
}

setup_gen_unit() {  # $1 = путь к nft
    ks_emergency_text | sed 's/^/# /; s/ $//' | sed '1s/^/# VPN kill switch.\n#\n/'
    cat <<EOF
[Unit]
Description=VPN kill switch: восстановить режим "интернет только через VPN" при загрузке
DefaultDependencies=no
Wants=network-pre.target
Before=network-pre.target
After=local-fs.target nftables.service
# если кто-то перезапустит или перечитает nftables.service (его конфиг начинается
# с flush ruleset), юнит следом заново загрузит правила
PartOf=nftables.service
ReloadPropagatedFrom=nftables.service
ConditionPathExists=$RULES_FILE

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$1 -f $RULES_FILE
ExecReload=$1 -f $RULES_FILE
# ExecStop намеренно отсутствует

[Install]
WantedBy=sysinit.target
EOF
}

# ------------------------- проверки -------------------------

setup_check_leftovers() {
    local -a found=() how=()
    local u d f unit_found=0
    if ks_have nft && ks_table_exists; then
        found+=("правила файрвола: таблица inet $TABLE")
        how+=("sudo nft delete table inet $TABLE")
    fi
    # ${UNIT_FILE%/*} = /etc/systemd/system (в тестах — папка песочницы)
    for u in vpn-killswitch.service vpn-killswitch-boot.service; do
        local this=0
        for d in "${UNIT_FILE%/*}" /run/systemd/system /usr/local/lib/systemd/system /usr/lib/systemd/system; do
            if [[ -e $d/$u || -L $d/$u ]]; then
                found+=("системный файл $d/$u")
                if (( this == 0 )); then how+=("sudo systemctl disable $u"); fi
                how+=("sudo rm -f $d/$u")
                this=1
            fi
        done
        for f in "${UNIT_FILE%/*}"/*.wants/"$u"; do
            if [[ -e $f || -L $f ]]; then
                found+=("ссылка автозапуска $f")
                if (( this == 0 )); then how+=("sudo rm -f $f"); fi
                this=1
            fi
        done
        if (( this )); then unit_found=1; fi
    done
    if [[ -e $RULES_DIR || -L $RULES_DIR ]]; then
        found+=("папка $RULES_DIR")
        how+=("sudo rm -rf $RULES_DIR")
    fi
    for f in /usr/local/bin/wg-killswitch-nft*; do
        if [[ -e $f || -L $f ]]; then
            found+=("файл $f")
            how+=("sudo rm -f $f")
        fi
    done
    if (( ${#found[@]} == 0 )); then
        ks_log INFO "проверка 3: остатков других установок нет"
        return 0
    fi
    if (( unit_found )); then how+=("sudo systemctl daemon-reload"); fi
    ks_error "Найдены остатки другой установки защиты:"
    for f in "${found[@]}"; do ks_error "  • $f"; done
    ks_error "Если они вам не нужны, удалите их командами:"
    for f in "${how[@]}"; do ks_error "  $f"; done
    ks_error "Затем запустите ./setup.sh снова."
    setup_stop "Скрипт сам ничего не удаляет."
}

setup_checks() {
    local f tmp never i
    SETUP_STEP="проверки"

    ks_log INFO "проверка 1: запущен как файл $KS_SELF → ок"

    # 2. Уже установлено?
    if [[ -e $KS_DIR/backup/manifest ]]; then
        setup_stop "Уже установлено. Для переустановки сначала запустите ./uninstall"
    fi
    for f in on off uninstall backup; do
        if [[ -e $KS_DIR/$f || -L $KS_DIR/$f ]]; then
            setup_stop "Рядом с setup.sh уже есть «$f», но нет записи об установке (backup/manifest). Удалите лишнее командой: sudo rm -rf \"$KS_DIR/$f\""
        fi
    done
    ks_log INFO "проверка 2: предыдущей установки в этой папке нет → ок"

    # 3. Остатки других установок.
    setup_check_leftovers

    # 4. apt-get
    if ! ks_have apt-get; then
        setup_stop "Система не поддерживается: нужна Ubuntu, Debian или Linux Mint."
    fi
    ks_log INFO "проверка 4: apt-get есть → ок"

    # 5. systemd
    if [[ ! -d /run/systemd/system || $(cat /proc/1/comm 2>/dev/null || true) != systemd ]]; then
        setup_stop "Система не поддерживается: нужна система с systemd."
    fi
    ks_log INFO "проверка 5: PID 1 = systemd → ок"

    # 6. NetworkManager
    if ! systemctl is-active --quiet NetworkManager.service || ! ks_nm_available; then
        setup_stop "NetworkManager не работает. Защита работает только с VPN, настроенным в NetworkManager."
    fi
    ks_log INFO "проверка 6: NetworkManager активен → ок"

    # 7, 8. L2TP-подключения и адреса их серверов.
    if ! ks_nm_scan; then
        setup_stop "Не удалось получить список подключений NetworkManager." "$KS_LAST_OUT"
    fi
    if (( KS_L2TP_TOTAL == 0 )); then
        setup_stop "Не найдено VPN-подключение L2TP. Сначала создайте VPN-подключение L2TP в настройках сети."
    fi
    ks_log INFO "проверка 7: L2TP-подключений: $KS_L2TP_TOTAL → ок"
    if (( ${#KS_VPN_GWS[@]} == 0 )); then
        setup_stop "Ни у одного VPN-подключения L2TP адрес сервера не записан цифрами (например 203.0.113.5). Такие подключения не поддерживаются."
    fi
    ks_log INFO "проверка 8: подходящих L2TP-подключений: ${#KS_VPN_GWS[@]} → ок"

    # 9. PPPoE
    if (( ${#KS_PPPOE_NAMES[@]} > 0 )); then
        setup_stop "Интернет на этом компьютере подключается через PPPoE («${KS_PPPOE_NAMES[0]}»). С таким подключением защита пропускала бы весь интернет мимо VPN, поэтому она не поддерживается."
    fi
    ks_log INFO "проверка 9: подключений PPPoE нет → ок"

    # 9a. Модемы (мобильный интернет, Bluetooth): старые модемы создают соединение ppp,
    # как VPN. Только предупреждение — современные модемы так не делают.
    for i in "${!KS_MODEM_NAMES[@]}"; do
        ks_warn "Найдено подключение через модем «${KS_MODEM_NAMES[i]}». Если модем создаёт такое же соединение, как VPN (ppp), то интернет через модем пойдёт мимо VPN, и защита это не перекроет."
    done
    ks_warn_foreign_ppp

    # 10. never-default
    for i in "${!KS_VPN_UUIDS[@]}"; do
        never=$(timeout 10 nmcli -g ipv4.never-default connection show "${KS_VPN_UUIDS[i]}" 2>/dev/null) || never=""
        if [[ $never == yes ]]; then
            ks_warn "VPN «${KS_VPN_NAMES[i]}» настроен пропускать через себя не весь интернет. С включённой защитой интернет может не работать даже при включённом VPN."
        else
            ks_log INFO "проверка 10: «${KS_VPN_NAMES[i]}»: весь трафик через VPN → ок"
        fi
    done

    # 11. nft
    if ks_have nft; then
        ks_log INFO "проверка 11: nft есть ($(command -v nft)) → ок"
    else
        SETUP_NEED_NFT=1
        ks_log INFO "проверка 11: nft нет → в план добавлена установка пакета nftables"
    fi

    # 12. Поддержка ядром: тестовый набор правил через nft -c (без применения).
    if (( SETUP_NEED_NFT == 0 )); then
        ks_tmp tmp
        ks_gen_rules "${KS_VPN_GWS[@]}" >"$tmp"
        if ! ks_run nft -c -f "$tmp"; then
            setup_stop "Ядро системы не поддерживает нужные функции файрвола (nf_tables, conntrack)." "$KS_LAST_OUT"
        fi
        ks_log INFO "проверка 12: тестовые правила приняты (nft -c) → ок"
    else
        ks_log INFO "проверка 12: будет выполнена после установки nftables (./on --check)"
    fi
}

setup_print_plan() {
    local names
    names=$(printf '%s\n' "${KS_VPN_NAMES[@]}" | ks_join ', ')
    printf '\n' || true
    if (( ${#KS_VPN_NAMES[@]} == 1 )); then
        ks_say "Найдено VPN-подключение: $names"
    else
        ks_say "Найдены VPN-подключения: $names"
    fi
    ks_say "Будет сделано:"
    if (( SETUP_NEED_NFT )); then
        ks_say "  • установлено: nftables"
    fi
    ks_say "  • созданы файлы on, off, uninstall и папка backup рядом с setup.sh"
    ks_say "  • создан системный файл $UNIT_FILE (пока выключен)"
    ks_say "  • создана папка $RULES_DIR"
    if [[ $ALLOW_LAN != yes ]]; then
        ks_say "  • при включённой защите домашняя сеть (принтер, роутер) будет недоступна"
    fi
    if [[ $ALLOW_INBOUND == yes ]]; then
        ks_say "  • при включённой защите ответы на подключения из интернета будут идти мимо VPN"
    fi
    if [[ $BLOCK_FORWARD != yes ]]; then
        ks_say "  • трафик контейнеров и виртуальных машин не будет блокироваться"
    fi
    ks_say "Работа интернета сейчас НЕ изменится. Защиту вы включите сами командой ./on"
}

# ------------------------- установка -------------------------

setup_install() {
    local before before_active after nft_path f

    SETUP_INSTALL_STARTED=1

    # 1. backup/ и манифест.
    SETUP_STEP="1: создание backup/"
    SETUP_BACKUP="$KS_DIR/backup"
    SETUP_MANIFEST="$SETUP_BACKUP/manifest"
    ks_run mkdir -m 0700 -- "$SETUP_BACKUP"
    SETUP_BACKUP_CREATED=1
    ks_run chown root:root -- "$SETUP_BACKUP"
    ks_run chmod 0700 -- "$SETUP_BACKUP"
    setup_manifest_add VERSION "$KS_VERSION"
    setup_manifest_add DATE "$(date --iso-8601=seconds)"
    setup_manifest_add DIR "$KS_DIR"

    # 2. Снимки исходного состояния.
    SETUP_STEP="2: снимок исходного состояния"
    if ks_have nft; then
        nft list ruleset >"$SETUP_BACKUP/ruleset-before.nft" 2>&1 || true
    else
        printf '# программы nft не было\n' >"$SETUP_BACKUP/ruleset-before.nft"
    fi
    before=$(ks_unit_state nftables.service)
    before_active=$(systemctl is-active nftables.service 2>/dev/null) || true
    setup_manifest_add UNIT_STATE nftables.service "$before"

    # 3. uninstall — первым.
    SETUP_STEP="3: создание uninstall"
    setup_manifest_add FILE_CREATED "$KS_DIR/uninstall"
    SETUP_LOCAL_CREATED+=("$KS_DIR/uninstall")
    setup_install_file "$KS_DIR/uninstall" 0755 setup_gen_script uninstall

    # 4. nftables.
    if (( SETUP_NEED_NFT )); then
        SETUP_STEP="4: установка nftables"
        setup_manifest_add PACKAGE nftables
        ks_say "Устанавливаю программу nftables..."
        ks_run env DEBIAN_FRONTEND=noninteractive apt-get update
        ks_run env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends nftables
        if ! ks_have nft; then
            KS_LAST_OUT="после установки пакета nftables программа nft не найдена"
            return 1
        fi
        after=$(ks_unit_state nftables.service)
        if [[ $(systemctl is-active nftables.service 2>/dev/null) == active && $before_active != active ]]; then
            ks_warn "Пакет nftables запустил свою службу nftables.service. Она могла сбросить правила файрвола UFW. Если UFW у вас включён, верните его правила командой: sudo ufw reload"
        fi
        if [[ $after == enabled && $before != enabled ]]; then
            ks_log INFO "пакет включил nftables.service — возвращаю как было"
            ks_run systemctl disable nftables.service
        fi
    fi
    nft_path=$(command -v nft)

    # 5. /etc/vpn-killswitch
    SETUP_STEP="5: создание $RULES_DIR"
    setup_manifest_add DIR_CREATED "$RULES_DIR"
    ks_run mkdir -m 0755 -- "$RULES_DIR"
    ks_run chown root:root -- "$RULES_DIR"

    # 6. systemd-юнит (не включается).
    SETUP_STEP="6: создание $UNIT_FILE"
    setup_manifest_add FILE_CREATED "$UNIT_FILE"
    setup_install_file "$UNIT_FILE" 0644 setup_gen_unit "$nft_path"
    ks_run systemctl daemon-reload

    # 7. on и off.
    SETUP_STEP="7: создание on и off"
    for f in on off; do
        setup_manifest_add FILE_CREATED "$KS_DIR/$f"
        SETUP_LOCAL_CREATED+=("$KS_DIR/$f")
        setup_install_file "$KS_DIR/$f" 0755 setup_gen_script "$f"
    done

    # 8. Самопроверка.
    SETUP_STEP="8: самопроверка"
    for f in uninstall on off; do
        ks_run bash -n "$KS_DIR/$f"
    done
    ks_run "$KS_DIR/on" --check
    ks_log INFO "самопроверка пройдена"

    SETUP_INSTALL_DONE=1
}

setup_main() {
    local arg rc=0
    for arg in "$@"; do
        case $arg in
            --check) SETUP_CHECK=1 ;;
            -y|--yes) SETUP_YES=1 ;;
            --no-lan) ALLOW_LAN=no ;;
            --no-inbound) ALLOW_INBOUND=no ;;
            --allow-inbound) ALLOW_INBOUND=yes ;;
            --no-block-forward) BLOCK_FORWARD=no ;;
            -h|--help) setup_usage; return 0 ;;
            *)
                printf 'Неизвестный параметр: %s\n\n' "$arg" >&2
                setup_usage >&2
                return 2
                ;;
        esac
    done

    # 1. Запущен как файл, папку можно определить.
    if [[ -z $SETUP_SRC || ! -f $SETUP_SRC ]]; then
        printf '%s\n' "Скачайте setup.sh в папку и запустите его как файл: ./setup.sh" >&2
        return 1
    fi
    ks_init_paths "$SETUP_SRC"
    if [[ ! -f $KS_SELF || $KS_DIR == *$'\n'* || $KS_DIR == *$'\t'* ]]; then
        printf '%s\n' "Не удалось определить папку setup.sh. Переложите его в обычную папку и запустите ./setup.sh" >&2
        return 1
    fi

    ks_elevate "$@"
    ks_setup_traps
    set -E
    trap 'setup_on_err "$?" "$LINENO" "$BASH_COMMAND"' ERR
    ks_log_init
    ks_log_start "$@"
    ks_log INFO "настройки: ALLOW_LAN=$ALLOW_LAN ALLOW_INBOUND=$ALLOW_INBOUND BLOCK_FORWARD=$BLOCK_FORWARD"
    ks_log_state "ДО" 1 || true

    setup_checks
    setup_print_plan

    if (( SETUP_CHECK )); then
        ks_say ""
        ks_say "Подробности: VPN-серверы: $(printf '%s\n' "${KS_VPN_GWS[@]}" | sort -u | ks_join ', '); nft: $(command -v nft || echo 'нет, будет установлен')"
        ks_say "Это была только проверка. Ничего не изменено."
        return 0
    fi
    if (( SETUP_YES == 0 )); then
        ks_ask "Продолжить?" || rc=$?
        if (( rc == 1 )); then
            KS_NO_DETAILS=1
            ks_say "Отменено. Ничего не изменено."
            exit 1
        elif (( rc != 0 )); then
            exit 1
        fi
    fi

    setup_install

    printf '\n' || true
    ks_say "Готово. Работа интернета не изменилась."
    ks_say "  ./on         — интернет только через VPN (сохранится после перезагрузки)"
    ks_say "  ./off        — обычный интернет"
    ks_say "  ./uninstall  — убрать всё и вернуть как было"
    ks_say "Не удаляйте эту папку, пока не запустите ./uninstall."
    printf '\nАварийное восстановление (если скрипты потеряются):\n' || true
    ks_emergency_text || true
    ks_log INFO "показан блок аварийного восстановления"
    return 0
}

# При подключении через «source» (тесты) установка не запускается.
if [[ -z ${BASH_SOURCE[0]:-} || ${BASH_SOURCE[0]} == "$0" ]]; then
    setup_main "$@"
    exit $?
fi
