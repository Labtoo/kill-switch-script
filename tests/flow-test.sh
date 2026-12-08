#!/bin/bash
# Сквозной тест setup.sh → on → off → uninstall без root и без влияния на систему.
#
# Запуск:  tests/flow-test.sh
#
# Как устроено:
#   * всё выполняется в `unshare -rn`: свой user namespace (uid 0) и пустое
#     сетевое пространство — настоящий nft применяет правила только там;
#   * systemctl, nmcli, apt-get, journalctl, resolvectl заменены заглушками;
#   * пути /etc/vpn-killswitch и /etc/systemd/system/... в копии setup.sh
#     перенаправлены в песочницу.
set -euo pipefail

HERE=$(dirname "$(readlink -f "$0")")
SRC="$HERE/../setup.sh"

if [[ ${KS_FLOW_INNER:-} != 1 ]]; then
    exec env KS_FLOW_INNER=1 unshare -rn "$BASH" "$(readlink -f "$0")" "$@"
fi

SB=$(mktemp -d "${TMPDIR:-/tmp}/ks-flow.XXXXXX")
trap 'rm -rf "$SB"' EXIT
MOCK="$SB/mock"
STATE="$SB/state"
ETC="$SB/etc"
PROJ="$SB/моя папка/kill switch"
SYSNET="$SB/sysnet"
mkdir -p "$MOCK" "$STATE" "$ETC/systemd/system" "$PROJ" "$SYSNET/eth0"
echo 1 >"$SYSNET/eth0/type"   # 1 = Ethernet, 512 = ppp

# ---------------- заглушки ----------------
cat >"$MOCK/systemctl" <<EOF
#!/bin/bash
S="$STATE"
UNITFILE="$ETC/systemd/system/vpn-killswitch.service"
EOF
cat >>"$MOCK/systemctl" <<'EOF'
echo "systemctl $*" >>"$S/systemctl.calls"
q=0; [[ ${1:-} == --quiet ]] && { q=1; shift; }
cmd=${1:-}; shift || true
[[ ${1:-} == --quiet ]] && { q=1; shift; }
u=${1:-}
exists() { [[ $1 == nftables.service ]] || { [[ $1 == vpn-killswitch.service ]] && [[ -f $UNITFILE ]]; }; }
case $cmd in
    is-enabled)
        if [[ -e $S/$u.enabled ]]; then echo enabled; exit 0; fi
        if exists "$u"; then echo disabled; exit 1; fi
        echo "Failed to get unit file state for $u: No such file or directory" >&2; exit 1 ;;
    is-active)
        if [[ $u == NetworkManager.service ]]; then ((q)) || echo active; exit 0; fi
        if [[ -e $S/$u.active ]]; then ((q)) || echo active; exit 0; fi
        ((q)) || echo inactive; exit 3 ;;
    enable)
        [[ -e $S/fail-enable ]] && { echo "Failed to enable unit: test" >&2; exit 1; }
        exists "$u" || { echo "Failed to enable unit: Unit file $u does not exist." >&2; exit 1; }
        touch "$S/$u.enabled"; echo "Created symlink /etc/systemd/system/sysinit.target.wants/$u → ..." >&2 ;;
    disable) rm -f "$S/$u.enabled" ;;
    stop) rm -f "$S/$u.active" ;;
    daemon-reload)
        if [[ -e $S/fail-daemon-reload-once ]]; then rm -f "$S/fail-daemon-reload-once"; echo "Failed to reload daemon: test" >&2; exit 1; fi ;;
    show) echo "ActiveState=inactive"; echo "Result=success"; echo "ExecMainStatus=0" ;;
    *) echo "mock systemctl: unknown $cmd" >&2; exit 1 ;;
esac
exit 0
EOF

cat >"$MOCK/nmcli" <<EOF
#!/bin/bash
S="$STATE"
EOF
cat >>"$MOCK/nmcli" <<'EOF'
mode=$(cat "$S/nm-mode" 2>/dev/null || echo normal)
U1=11111111-2222-3333-4444-555555555555
U2=66666666-7777-8888-9999-000000000000
U3=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee
args="$*"
case $args in
    "-t -f RUNNING general") echo running ;;
    "--version") echo "nmcli tool, version 1.36.6 (mock)" ;;
    "-t -f NAME,UUID,TYPE connection show")
        echo "Wired connection 1:$U3:802-3-ethernet"
        case $mode in
            normal) echo 'Офис VPN\: главный:'"$U1"':vpn'; echo "OpenVPN work:$U2:vpn" ;;
            two)    echo 'Офис VPN\: главный:'"$U1"':vpn'; echo "Second:$U2:vpn" ;;
            none)   ;;
            hostname) echo "Office:$U1:vpn" ;;
            pppoe)  echo "Office:$U1:vpn"; echo "DSL:$U2:pppoe" ;;
        esac ;;
    "-g vpn.service-type connection show $U1") echo org.freedesktop.NetworkManager.l2tp ;;
    "-g vpn.service-type connection show $U2")
        if [[ $mode == two ]]; then echo org.freedesktop.NetworkManager.l2tp; else echo org.freedesktop.NetworkManager.openvpn; fi ;;
    "-g vpn.data connection show $U1")
        if [[ $mode == hostname ]]; then
            echo "gateway = vpn.example.com, ipsec-enabled = yes, ipsec-psk = SECRETPSK, password-flags = 0, user = secretuser"
        else
            echo "gateway = 203.0.113.5, ipsec-enabled = yes, ipsec-psk = SECRETPSK, password-flags = 0, user = secretuser"
        fi ;;
    "-g vpn.data connection show $U2") echo "gateway = 198.51.100.77, user = otheruser, password-flags = 1" ;;
    "-g ipv4.never-default connection show "*) echo no ;;
    "-t -f UUID,STATE connection show --active")
        [[ -e $S/vpn-up ]] && echo "$U1:activated"
        echo "$U3:activated" ;;
    "-t -f TYPE connection show --active")
        [[ -e $S/vpn-up ]] && echo "vpn"
        echo "802-3-ethernet" ;;
    "-t -f NAME,TYPE,DEVICE connection show --active")
        [[ -e $S/vpn-up ]] && echo "Office:vpn:ppp0"
        echo "Wired connection 1:802-3-ethernet:eth0" ;;
    *) echo "mock nmcli: unknown: $args" >&2; exit 1 ;;
esac
EOF

cat >"$MOCK/apt-get" <<'EOF'
#!/bin/bash
echo "mock apt-get $*"
EOF
printf '#!/bin/bash\necho "-- No entries --"\n' >"$MOCK/journalctl"
printf '#!/bin/bash\necho "Global: 127.0.0.53"\n' >"$MOCK/resolvectl"
chmod +x "$MOCK"/*

# ---------------- копия setup.sh для песочницы ----------------
sed -e "s|PATH=/usr/local/sbin:|PATH=$MOCK:/usr/local/sbin:|" \
    -e "s|^RULES_DIR=\"/etc/vpn-killswitch\"|RULES_DIR=\"$ETC/vpn-killswitch\"|" \
    -e "s|^RULES_FILE=\"/etc/vpn-killswitch/rules.nft\"|RULES_FILE=\"$ETC/vpn-killswitch/rules.nft\"|" \
    -e "s|^UNIT_FILE=\"/etc/systemd/system/vpn-killswitch.service\"|UNIT_FILE=\"$ETC/systemd/system/vpn-killswitch.service\"|" \
    -e "s|^KS_SYS_NET=\"/sys/class/net\"|KS_SYS_NET=\"$SYSNET\"|" \
    "$SRC" >"$PROJ/setup.sh"
chmod +x "$PROJ/setup.sh"
grep -q "RULES_DIR=\"$ETC" "$PROJ/setup.sh" || { echo "подмена путей не сработала"; exit 1; }
grep -q "KS_SYS_NET=\"$SYSNET" "$PROJ/setup.sh" || { echo "подмена KS_SYS_NET не сработала"; exit 1; }

# ---------------- помощники ----------------
PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); printf 'PASS  %s\n' "$1"; }
bad()  { FAIL=$((FAIL+1)); printf 'FAIL  %s\n' "$1"; }
check() { local d=$1; shift; if "$@"; then ok "$d"; else bad "$d"; fi; }
OUT=""; RC=0
run() { RC=0; OUT=$("$@" 2>&1 </dev/null) || RC=$?; }
has() { grep -qF -- "$1" <<<"$OUT"; }
table_on() { nft list table inet vpn_killswitch >/dev/null 2>&1; }
enabled() { [[ -e $STATE/vpn-killswitch.service.enabled ]]; }
show() { printf '%s\n' "$OUT" | sed 's/^/      | /'; }

# посторонняя таблица — должна пережить всё
nft -f - <<'EOF'
table inet other_fw {
    chain input { type filter hook input priority 0; policy accept; }
}
EOF
RULESET0=$(nft list ruleset)

echo "== setup --check"
run "$PROJ/setup.sh" --check
check "setup --check: код 0" [ "$RC" = 0 ]; [ "$RC" = 0 ] || show
check "setup --check: план выведен" has "Будет сделано"
check "setup --check: backup/ не создан" [ ! -e "$PROJ/backup" ]
check "setup --check: logs/ создан" [ -d "$PROJ/logs" ]

echo "== сбой setup на шаге 6 (daemon-reload)"
touch "$STATE/fail-daemon-reload-once"
run "$PROJ/setup.sh" -y
check "сбой setup: код ≠ 0" [ "$RC" != 0 ]
check "сбой setup: сообщение об отмене" has "все изменения отменены"
[[ $RC != 0 ]] && has "все изменения отменены" || show
check "сбой setup: в папке только setup.sh и logs" [ "$(cd "$PROJ" && ls -A | sort | tr '\n' ' ')" = "logs setup.sh " ]
check "сбой setup: нет $ETC/vpn-killswitch" [ ! -e "$ETC/vpn-killswitch" ]
check "сбой setup: нет юнита" [ ! -e "$ETC/systemd/system/vpn-killswitch.service" ]
check "сбой setup: ruleset не изменился" [ "$(nft list ruleset)" = "$RULESET0" ]
check "сбой setup: в журнале шаг отката" grep -q "ROLLBACK" "$PROJ/logs/killswitch.log"

echo "== сбой setup, когда читатель вывода уже закрылся (SIGPIPE)"
touch "$STATE/fail-daemon-reload-once"
( "$PROJ/setup.sh" -y 2>&1 </dev/null | true ) || true
sleep 0.5
check "SIGPIPE: в папке только setup.sh и logs" [ "$(cd "$PROJ" && ls -A | sort | tr '\n' ' ')" = "logs setup.sh " ]
check "SIGPIPE: нет $ETC/vpn-killswitch" [ ! -e "$ETC/vpn-killswitch" ]
check "SIGPIPE: нет юнита" [ ! -e "$ETC/systemd/system/vpn-killswitch.service" ]
rm -f "$STATE/fail-daemon-reload-once"

echo "== setup -y"
run "$PROJ/setup.sh" -y
check "setup: код 0" [ "$RC" = 0 ]; [ "$RC" = 0 ] || show
check "setup: сообщение Готово" has "Готово. Работа интернета не изменилась."
check "setup: предупреждений об OpenVPN нет" bash -c '! grep -q OpenVPN <<<"$1"' _ "$OUT"
for f in on off uninstall; do
    check "setup: $f 0755" [ "$(stat -c %a "$PROJ/$f")" = 755 ]
    check "setup: $f root:root" [ "$(stat -c %u:%g "$PROJ/$f")" = 0:0 ]
done
check "setup: backup 0700" [ "$(stat -c %a "$PROJ/backup")" = 700 ]
check "setup: юнит создан" [ -f "$ETC/systemd/system/vpn-killswitch.service" ]
check "setup: юнит НЕ включён" [ ! -e "$STATE/vpn-killswitch.service.enabled" ]
check "setup: ruleset не изменился" [ "$(nft list ruleset)" = "$RULESET0" ]
check "setup: манифест с TAB" grep -qP '^FILE_CREATED\t' "$PROJ/backup/manifest"
check "setup: uninstall первым в манифесте" bash -c 'grep FILE_CREATED "$1" | head -1 | grep -q "/uninstall$"' _ "$PROJ/backup/manifest"
check "setup: ExecStart с путём nft" grep -q "^ExecStart=$(command -v nft) -f " "$ETC/systemd/system/vpn-killswitch.service"
for f in on off uninstall; do check "bash -n $f" bash -n "$PROJ/$f"; done
UNITF="$ETC/systemd/system/vpn-killswitch.service"
check "setup: юнит перечитывает правила вслед за nftables (reload)" grep -q "^ReloadPropagatedFrom=nftables.service$" "$UNITF"
check "setup: у юнита есть ExecReload с путём nft" grep -q "^ExecReload=$(command -v nft) -f " "$UNITF"
check "setup: в on по умолчанию ALLOW_INBOUND=no" grep -q "^ALLOW_INBOUND=no" "$PROJ/on"
check "setup: предупреждения про IPsec нет (он включён)" bash -c '! grep -q "без шифрования" <<<"$1"' _ "$OUT"
check "setup: предупреждения про чужое ppp нет" bash -c '! grep -q "Соединений вида ppp" <<<"$1"' _ "$OUT"
if command -v shellcheck >/dev/null 2>&1; then
    for f in on off uninstall; do
        check "shellcheck $f" shellcheck -S warning "$PROJ/$f"
    done
else
    echo "SKIP  shellcheck не установлен — сгенерированные скрипты не проверены"
fi

echo "== setup повторно"
run "$PROJ/setup.sh" -y
check "повторный setup: код ≠ 0" [ "$RC" != 0 ]
check "повторный setup: «Уже установлено»" has "Уже установлено"

echo "== on (VPN выключен)"
run "$PROJ/on"
check "on: код 0" [ "$RC" = 0 ]; [ "$RC" = 0 ] || show
check "on: сообщение про выключенный VPN" has "Сейчас VPN выключен"
check "on: таблица есть" table_on
check "on: юнит включён" enabled
check "on: rules.nft 0600" [ "$(stat -c %a "$ETC/vpn-killswitch/rules.nft")" = 600 ]
check "on: сервер в правилах" grep -q "203.0.113.5" "$ETC/vpn-killswitch/rules.nft"
check "on: OpenVPN-сервер не в правилах" bash -c '! grep -q 198.51.100.77 "$1"' _ "$ETC/vpn-killswitch/rules.nft"
check "on: посторонняя таблица на месте" bash -c "nft list table inet other_fw >/dev/null"
check "on: нет временных файлов" [ -z "$(ls -A "$ETC/vpn-killswitch" | grep -v '^rules.nft$')" ]
check "on: к VPN-серверу только порты VPN" grep -q "ip daddr @vpn_servers udp dport { 500, 4500, 1701 } accept" "$ETC/vpn-killswitch/rules.nft"
check "on: к VPN-серверу нет правила «всё разрешено»" bash -c '! grep -qE "ip daddr @vpn_servers accept" "$1"' _ "$ETC/vpn-killswitch/rules.nft"
check "on: нет ответов на входящие по умолчанию" bash -c '! grep -q "ct direction reply" "$1"' _ "$ETC/vpn-killswitch/rules.nft"

echo "== on: чужое соединение ppp при выключенном VPN → предупреждение"
mkdir -p "$SYSNET/ppp9"; echo 512 >"$SYSNET/ppp9/type"
run "$PROJ/on"
check "чужое ppp: код 0" [ "$RC" = 0 ]
check "чужое ppp: предупреждение" has "Соединений вида ppp (ppp9) больше"
rm -rf "$SYSNET/ppp9"

echo "== on повторно (VPN включён)"
touch "$STATE/vpn-up"
mkdir -p "$SYSNET/ppp0"; echo 512 >"$SYSNET/ppp0/type"   # туннель VPN
T1=$(nft list table inet vpn_killswitch)
run "$PROJ/on"
check "on повторно: код 0" [ "$RC" = 0 ]; [ "$RC" = 0 ] || show
check "on повторно: сообщение про включённый VPN" has "Интернет работает только через VPN"
check "on повторно: таблица та же" [ "$(nft list table inet vpn_killswitch)" = "$T1" ]

echo "== on с двумя L2TP"
echo two >"$STATE/nm-mode"
run "$PROJ/on"
check "on (2 L2TP): код 0" [ "$RC" = 0 ]
check "on (2 L2TP): оба сервера" bash -c 'nft list set inet vpn_killswitch vpn_servers | grep -q 198.51.100.77 && nft list set inet vpn_killswitch vpn_servers | grep -q 203.0.113.5'
check "on (2 L2TP): предупреждение про VPN без IPsec" has "«Second» работает без шифрования"
check "on (2 L2TP): ppp0 VPN не считается чужим" bash -c '! grep -q "Соединений вида ppp" <<<"$1"' _ "$OUT"
echo normal >"$STATE/nm-mode"
run "$PROJ/on"
T1=$(nft list table inet vpn_killswitch)
R1=$(sha256sum <"$ETC/vpn-killswitch/rules.nft")

echo "== on без L2TP"
echo none >"$STATE/nm-mode"
run "$PROJ/on"
check "on без L2TP: код ≠ 0" [ "$RC" != 0 ]
check "on без L2TP: сообщение" has "Не найдено VPN-подключение L2TP"
check "on без L2TP: таблица не изменилась" [ "$(nft list table inet vpn_killswitch)" = "$T1" ]
check "on без L2TP: файл не изменился" [ "$(sha256sum <"$ETC/vpn-killswitch/rules.nft")" = "$R1" ]

echo "== on с именем сервера вместо IP"
echo hostname >"$STATE/nm-mode"
run "$PROJ/on"
check "on hostname: код ≠ 0" [ "$RC" != 0 ]
check "on hostname: предупреждение" has "адрес сервера записан именем"
check "on hostname: таблица не изменилась" [ "$(nft list table inet vpn_killswitch)" = "$T1" ]
echo normal >"$STATE/nm-mode"

echo "== off"
run "$PROJ/off"
check "off: код 0" [ "$RC" = 0 ]; [ "$RC" = 0 ] || show
check "off: «Защита выключена»" has "Защита выключена. Интернет работает как обычно."
check "off: таблицы нет" bash -c '! nft list table inet vpn_killswitch >/dev/null 2>&1'
check "off: юнит выключен" [ ! -e "$STATE/vpn-killswitch.service.enabled" ]
check "off: rules.nft удалён" [ ! -e "$ETC/vpn-killswitch/rules.nft" ]
check "off: ruleset как в начале" [ "$(nft list ruleset)" = "$RULESET0" ]
run "$PROJ/off"
check "off повторно: код 0" [ "$RC" = 0 ]
check "off повторно: «уже выключена»" has "Защита уже выключена"

echo "== on: systemctl enable не работает → откат"
touch "$STATE/fail-enable"
run "$PROJ/on"
rm -f "$STATE/fail-enable"
check "on (сбой enable): код ≠ 0" [ "$RC" != 0 ]
check "on (сбой enable): таблицы нет" bash -c '! nft list table inet vpn_killswitch >/dev/null 2>&1'
check "on (сбой enable): rules.nft нет" [ ! -e "$ETC/vpn-killswitch/rules.nft" ]
check "on (сбой enable): «Подробности:»" has "Подробности:"

echo "== on, затем сбой enable при включённой защите → остаётся прежняя"
run "$PROJ/on"
T1=$(nft list table inet vpn_killswitch)
rm -f "$STATE/vpn-killswitch.service.enabled"   # кто-то выключил автозапуск
touch "$STATE/fail-enable"
echo two >"$STATE/nm-mode"
run "$PROJ/on"
rm -f "$STATE/fail-enable"; echo normal >"$STATE/nm-mode"
check "on (сбой enable, защита была): код ≠ 0" [ "$RC" != 0 ]
check "on (сбой enable, защита была): таблица прежняя" [ "$(nft list table inet vpn_killswitch)" = "$T1" ]
check "on (сбой enable, защита была): файл прежний" grep -qv 198.51.100.77 "$ETC/vpn-killswitch/rules.nft"

echo "== журнал недоступен"
mv "$PROJ/logs" "$SB/logs.saved"
echo "file" >"$PROJ/logs"
run "$PROJ/on"
check "logs-файл: on код 0" [ "$RC" = 0 ]
check "logs-файл: одно предупреждение" [ "$(grep -c 'журнал недоступен' <<<"$OUT")" = 1 ]
rm -f "$PROJ/logs"; mv "$SB/logs.saved" "$PROJ/logs"

echo "== ротация и трассировки"
head -c 1100000 /dev/zero | tr '\0' 'x' >"$PROJ/logs/killswitch.log"
run "$PROJ/off"
check "ротация: появился .1" [ -f "$PROJ/logs/killswitch.log.1" ]
check "ротация: новый журнал маленький" [ "$(stat -c %s "$PROJ/logs/killswitch.log")" -lt 100000 ]
for i in $(seq 1 32); do "$PROJ/off" >/dev/null 2>&1; done
n=$(find "$PROJ/logs/trace" -name '*.trace' | wc -l)
check "трассировки: хранится не больше 30 (сейчас $n)" [ "$n" -le 30 ]

echo "== перенос папки, on, uninstall"
mv "$SB/моя папка" "$SB/новая папка"
PROJ="$SB/новая папка/kill switch"
run "$PROJ/on"
check "после переноса: on код 0" [ "$RC" = 0 ]
run "$PROJ/off"
check "после переноса: off код 0" [ "$RC" = 0 ]
run "$PROJ/on"
run "$PROJ/uninstall" -y
check "uninstall: код 0" [ "$RC" = 0 ]; [ "$RC" = 0 ] || show
check "uninstall: сообщение" has "Всё возвращено как было до установки."
check "uninstall: таблицы нет" bash -c '! nft list table inet vpn_killswitch >/dev/null 2>&1'
check "uninstall: ruleset как в начале" [ "$(nft list ruleset)" = "$RULESET0" ]
check "uninstall: юнита нет" [ ! -e "$ETC/systemd/system/vpn-killswitch.service" ]
check "uninstall: /etc/vpn-killswitch нет" [ ! -e "$ETC/vpn-killswitch" ]
check "uninstall: в папке только setup.sh и logs" [ "$(cd "$PROJ" && ls -A | sort | tr '\n' ' ')" = "logs setup.sh " ]
run "$PROJ/setup.sh" -y
check "setup после uninstall: код 0" [ "$RC" = 0 ]
run "$PROJ/uninstall" -y
check "второй uninstall: код 0" [ "$RC" = 0 ]

echo "== защита от подмены файла ссылкой (ks_fd_check)"
echo keep >"$SB/victim"
ln -s "$SB/victim" "$SB/link"
: >"$SB/plain"
fdcheck() {  # ПУТЬ: открыть дозаписью и проверить, как это делает журнал
    bash -c 'source "$1"; exec {fd}>>"$2"; ks_fd_check "$fd" "$2"' _ "$PROJ/setup.sh" "$1"
}
nfdcheck() { ! fdcheck "$1" >/dev/null; }
check "ks_fd_check: обычный пустой файл принят" [ "$(fdcheck "$(readlink -f "$SB")/plain")" = "0|0" ]
check "ks_fd_check: файл через ссылку отвергнут" nfdcheck "$SB/link"
mkdir -p "$SB/realdir"; : >"$SB/realdir/f"; ln -s "$SB/realdir" "$SB/linkdir"
check "ks_fd_check: файл в подменённой папке отвергнут" nfdcheck "$SB/linkdir/f"
check "ks_fd_check: в файл-жертву ничего не дописано" [ "$(cat "$SB/victim")" = keep ]

echo "== журнал"
check "журнал: нет секретов" bash -c '! grep -rqiE "secretuser|otheruser|SECRETPSK|password|psk|ipsec-enabled" "$1"' _ "$PROJ/logs"
check "журнал: grep из чек-листа (п. 17) пуст" bash -c '! grep -riqE "password|secret|psk|user" "$1"' _ "$PROJ/logs"
check "журнал: есть STATE ДО/ПОСЛЕ" bash -c 'grep -q "состояние ДО" "$1" && grep -q "состояние ПОСЛЕ" "$1"' _ "$PROJ/logs/killswitch.log"
check "журнал: есть CMD nft -f" grep -q "CMD    nft -f " "$PROJ/logs/killswitch.log"
check "журнал: найден VPN" grep -q "Найден VPN: Офис VPN: главный (l2tp), сервер 203.0.113.5" "$PROJ/logs/killswitch.log"

echo
echo "Итог: PASS=$PASS FAIL=$FAIL"
if [[ ${KS_FLOW_KEEP:-} == 1 ]]; then
    trap - EXIT
    echo "Песочница сохранена: $SB"
fi
[[ $FAIL == 0 ]]
