#!/usr/bin/env bash
# netns-test.sh - behaviour tests for the VPN kill-switch nftables rules (docs/DESIGN.md section 6, tests/README.md).
#
#   tests/netns-test.sh RULES_FILE [--no-lan] [--allow-inbound] [--no-block-forward]
#                                  [--experiment] [-v]
#
# The flags describe the variant RULES_FILE was generated with (ALLOW_LAN=no,
# ALLOW_INBOUND=yes, BLOCK_FORWARD=no). Since setup.sh v2 the default is ALLOW_INBOUND=no;
# --no-inbound is accepted and means the default. --experiment additionally runs the
# "output chain priority vs conntrack" matrix (-200 vs -199) on copies of RULES_FILE.
#
# SAFETY: nothing is ever applied to the host. Every test runs inside a fresh
# unprivileged user+net+pid+mount namespace (`unshare -rnpfm`); the script refuses to
# touch nft/ip unless it sees an empty network namespace. No sudo is used or needed.
#
# Topology inside each namespace set (all addresses are documentation/test ranges):
#
#   host ns (rules loaded here)              world ns
#   eth0  198.51.100.2/24 192.168.1.2/24 ---- w-eth0 198.51.100.1 (gw) 192.168.1.1 (LAN)
#         2001:db8:1::2 fd00:1::2 fe80::2        2001:db8:1::1 fd00:1::1 fe80::1
#   ppp0  100.64.0.2/30 ------------------- w-ppp0 100.64.0.1
#   ctr0  172.17.0.1/16 fd17::1 --+          lo: 203.0.113.5 (VPN server), 198.18.0.1
#                                 |              (internet), 198.19.0.1 (reached via
#   ctr ns: c-eth0 172.17.0.2 ----+              ppp0), 2001:db8:ffff::1 (v6 internet)
#           fd17::2 (container, forwarded by host)
#
# XFAIL = known, documented limitation (docs/DESIGN.md section 6.2), does not fail the run.
# Exit code: 0 no FAIL (WARN/XFAIL allowed), 1 at least one FAIL, 2 usage/environment error.
set -u -o pipefail

SELF=$(readlink -f "${BASH_SOURCE[0]}")
NS_TIMEOUT=300      # hard limit for one namespace run, seconds
T=1.2               # timeout of a single network probe, seconds

die() { echo "netns-test: $*" >&2; exit 2; }

usage() {
    sed -n '2,10p' "$SELF" | sed 's/^# \{0,1\}//'
    exit 2
}

# ============================================================================ helper
write_helper() {
    cat > "$1" <<'PYEOF'
"""Tiny network helper for netns-test.sh (no nc/socat needed).

  serve [--tcp P,..] [--udp P,..] [--push-tcp P] [--push-udp P] --trigger F --resdir D --ready F
  tcp HOST PORT [--sport N] [--timeout S]           connect, send token, expect echo
  udp HOST PORT [--sport N] [--bcast] [--dev IF] [--timeout S]
  hold tcp|udp client-first|server-first HOST PORT --trigger F --result F
Exit 0 = traffic worked, 1 = it did not (reason on stdout).
"""
import argparse, errno, os, signal, socket, struct, sys, threading, time

SO_BINDTODEVICE = getattr(socket, "SO_BINDTODEVICE", 25)
IP_PKTINFO = getattr(socket, "IP_PKTINFO", 8)


# UDP servers bound to the wildcard address must answer FROM the address the request
# was sent TO (otherwise the reply does not match the flow / a connected client socket).
def udp_recv(s):
    d, anc, _flags, addr = s.recvmsg(4096, 1024)
    return d, addr, anc


def udp_reply(s, data, addr, anc):
    out = []
    for lvl, typ, raw in anc:
        if lvl == socket.IPPROTO_IP and typ == IP_PKTINFO and len(raw) >= 12:
            _ifi, _spec, dst = struct.unpack("I4s4s", raw[:12])
            if dst[0] < 224:  # not multicast/broadcast
                out.append((lvl, typ, struct.pack("I4s4s", 0, dst, bytes(4))))
        elif lvl == socket.IPPROTO_IPV6 and typ == socket.IPV6_PKTINFO and raw[0] != 0xFF:
            out.append((lvl, typ, raw))
    s.sendmsg([data], out, 0, addr)


def addrinfo(host, port, stype):
    return socket.getaddrinfo(host, port, 0, stype)[0]


def reason(e):
    if isinstance(e, socket.timeout):
        return "timeout"
    if isinstance(e, OSError) and e.errno:
        return errno.errorcode.get(e.errno, str(e.errno))
    return repr(e)


def wait_file(path, limit):
    end = time.time() + limit
    while time.time() < end:
        if os.path.exists(path):
            return True
        time.sleep(0.05)
    return False


def write(path, text):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write(text + "\n")
    os.replace(tmp, path)


def recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        d = s.recv(n - len(buf))
        if not d:
            raise ConnectionResetError(errno.ECONNRESET, "eof")
        buf += d
    return buf


def mksock(fam, stype, sport=None, dev=None, bcast=False):
    s = socket.socket(fam, stype)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if bcast:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    if dev:
        s.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, dev.encode())
    if sport:
        s.bind(("::" if fam == socket.AF_INET6 else "0.0.0.0", sport))
    return s


# ---------------------------------------------------------------- clients
def cmd_tcp(a):
    tok = os.urandom(6).hex().encode()
    ai = addrinfo(a.host, a.port, socket.SOCK_STREAM)
    s = mksock(ai[0], socket.SOCK_STREAM, a.sport)
    s.settimeout(a.timeout)
    try:
        s.connect(ai[4])
        s.sendall(tok)
        ok = recv_exact(s, len(tok)) == tok
        print("ok" if ok else "bad echo")
        return 0 if ok else 1
    except Exception as e:
        print(reason(e))
        return 1
    finally:
        s.close()


def cmd_udp(a):
    tok = os.urandom(6).hex().encode()
    ai = addrinfo(a.host, a.port, socket.SOCK_DGRAM)
    s = mksock(ai[0], socket.SOCK_DGRAM, a.sport, a.dev, a.bcast)
    s.settimeout(a.timeout)
    end = time.time() + a.timeout
    try:
        s.sendto(tok, ai[4])
        while time.time() < end:
            s.settimeout(max(0.01, end - time.time()))
            d, _ = s.recvfrom(2048)
            if d == tok:
                print("ok")
                return 0
        print("timeout")
        return 1
    except Exception as e:
        print(reason(e))
        return 1
    finally:
        s.close()


def cmd_hold(a):
    """Open a flow now, write <result>.setup, wait for the trigger, then test it again."""
    stype = socket.SOCK_STREAM if a.proto == "tcp" else socket.SOCK_DGRAM
    ai = addrinfo(a.host, a.port, stype)
    s = mksock(ai[0], stype)
    s.settimeout(2)
    try:
        if a.proto == "tcp":
            s.connect(ai[4])
            s.sendall(b"hello")
            assert recv_exact(s, 5) == b"hello"
        else:
            s.connect(ai[4])
            s.send(b"hello")
            assert s.recv(100) == b"hello"
    except Exception as e:
        write(a.result + ".setup", "SETUPFAIL " + reason(e))
        return 1
    write(a.result + ".setup", "OK")
    if a.mode == "client-first":
        if not wait_file(a.trigger, 120):
            return 1
        try:
            s.settimeout(2)
            if a.proto == "tcp":
                s.sendall(b"again")
                ok = recv_exact(s, 5) == b"again"
            else:
                s.send(b"again")
                ok = s.recv(100) == b"again"
            write(a.result, "ALIVE" if ok else "DEAD bad-echo")
        except Exception as e:
            write(a.result, "DEAD " + reason(e))
    else:  # server-first: the peer speaks first after the trigger, we answer
        try:
            s.settimeout(120)
            d = recv_exact(s, 4) if a.proto == "tcp" else s.recv(100)
            if d == b"push":
                if a.proto == "tcp":
                    s.sendall(b"ack")
                else:
                    s.send(b"ack")
            write(a.result, "client got %r, sent ack" % d)
            time.sleep(3)  # keep socket open while the server waits for ack
        except Exception as e:
            write(a.result, "client " + reason(e))
    s.close()
    return 0


# ---------------------------------------------------------------- servers
def tcp_echo_conn(c):
    c.settimeout(120)
    try:
        while True:
            d = c.recv(4096)
            if not d:
                break
            c.sendall(d)
    except Exception:
        pass
    c.close()


def listeners(port, stype):
    out = []
    for fam, host in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
        s = socket.socket(fam, stype)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if fam == socket.AF_INET6:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        if stype == socket.SOCK_DGRAM:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            if fam == socket.AF_INET:
                s.setsockopt(socket.IPPROTO_IP, IP_PKTINFO, 1)
            else:
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVPKTINFO, 1)
        s.bind((host, port))
        if stype == socket.SOCK_STREAM:
            s.listen(16)
        out.append(s)
    return out


def thread(fn, *args):
    t = threading.Thread(target=fn, args=args, daemon=True)
    t.start()


def tcp_accept_loop(s, handler):
    while True:
        try:
            c, _ = s.accept()
        except OSError:
            return
        thread(handler, c)


def udp_echo_loop(s):
    while True:
        try:
            d, addr, anc = udp_recv(s)
            udp_reply(s, d, addr, anc)
        except OSError:
            time.sleep(0.01)


def push_tcp_conn(c, trigger, result):
    try:
        c.settimeout(120)
        if recv_exact(c, 5) != b"hello":
            return
        c.sendall(b"hello")
        if not wait_file(trigger, 120):
            return
        time.sleep(0.1)
        c.sendall(b"push")
        c.settimeout(2)
        ok = recv_exact(c, 3) == b"ack"
        write(result, "ALIVE" if ok else "DEAD bad-ack")
    except Exception as e:
        write(result, "DEAD " + reason(e))
    finally:
        c.close()


def push_udp_loop(s, trigger, result):
    d, addr, anc = udp_recv(s)
    if d != b"hello":
        return
    udp_reply(s, b"hello", addr, anc)
    if not wait_file(trigger, 120):
        return
    time.sleep(0.1)
    udp_reply(s, b"push", addr, anc)
    s.settimeout(2)
    try:
        while True:
            d, a2, _ = udp_recv(s)
            if a2[:2] == addr[:2] and d == b"ack":
                write(result, "ALIVE")
                return
    except Exception as e:
        write(result, "DEAD " + reason(e))


def ports(v):
    return [int(p) for p in v.split(",") if p] if v else []


def cmd_serve(a):
    for p in ports(a.tcp):
        for s in listeners(p, socket.SOCK_STREAM):
            thread(tcp_accept_loop, s, tcp_echo_conn)
    for p in ports(a.udp):
        for s in listeners(p, socket.SOCK_DGRAM):
            thread(udp_echo_loop, s)
    if a.push_tcp:
        s = listeners(a.push_tcp, socket.SOCK_STREAM)[0]
        res = os.path.join(a.resdir, "push-tcp")
        thread(tcp_accept_loop, s, lambda c: push_tcp_conn(c, a.trigger, res))
    if a.push_udp:
        s = listeners(a.push_udp, socket.SOCK_DGRAM)[0]
        thread(push_udp_loop, s, a.trigger, os.path.join(a.resdir, "push-udp"))
    write(a.ready, "ready")
    time.sleep(a.lifetime)
    return 0


def main():
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, signal.SIG_DFL)
    p = argparse.ArgumentParser()
    sp = p.add_subparsers(dest="cmd", required=True)
    s = sp.add_parser("serve")
    s.add_argument("--tcp"); s.add_argument("--udp")
    s.add_argument("--push-tcp", type=int); s.add_argument("--push-udp", type=int)
    s.add_argument("--trigger"); s.add_argument("--resdir"); s.add_argument("--ready", required=True)
    s.add_argument("--lifetime", type=float, default=600)
    for name in ("tcp", "udp"):
        c = sp.add_parser(name)
        c.add_argument("host"); c.add_argument("port", type=int)
        c.add_argument("--sport", type=int); c.add_argument("--timeout", type=float, default=1.5)
        if name == "udp":
            c.add_argument("--bcast", action="store_true"); c.add_argument("--dev")
    h = sp.add_parser("hold")
    h.add_argument("proto", choices=["tcp", "udp"])
    h.add_argument("mode", choices=["client-first", "server-first"])
    h.add_argument("host"); h.add_argument("port", type=int)
    h.add_argument("--trigger", required=True); h.add_argument("--result", required=True)
    a = p.parse_args()
    return {"serve": cmd_serve, "tcp": cmd_tcp, "udp": cmd_udp, "hold": cmd_hold}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
PYEOF
}

# ============================================================================ results
# Every namespace run appends one word per check to $WORK/results; the outer process
# counts them. Lines go to stdout as they happen.
record() {  # STATUS ID DESC [DETAIL]
    local st=$1 id=$2 desc=$3 det=${4:-}
    if [ -n "$det" ] && { [ "$st" != PASS ] || [ "${VERBOSE:-0}" = 1 ]; }; then
        printf '%-4s [%s] %s -- %s\n' "$st" "$id" "$desc" "$det"
    else
        printf '%-4s [%s] %s\n' "$st" "$id" "$desc"
    fi
    echo "$st" >> "$WORK/results"
}
section() { printf '\n== %s\n' "$*"; }
info()    { printf '     %s\n' "$*"; }

# ============================================================================ outer
outer() {
    local rules="" experiment=0 a
    LAN=1 IN=0 FWD=1 VERBOSE=0
    for a in "$@"; do
        case $a in
            --no-lan) LAN=0 ;;
            --no-inbound) IN=0 ;;
            --allow-inbound) IN=1 ;;
            --no-block-forward) FWD=0 ;;
            --experiment) experiment=1 ;;
            -v|--verbose) VERBOSE=1 ;;
            -h|--help) usage ;;
            -*) die "unknown option: $a" ;;
            *) [ -z "$rules" ] || die "only one rules file expected"; rules=$a ;;
        esac
    done
    [ -n "$rules" ] || usage
    [ -f "$rules" ] && [ -r "$rules" ] || die "cannot read rules file: $rules"
    rules=$(readlink -f "$rules")
    for a in unshare nsenter ip nft python3 timeout ping readlink mktemp; do
        command -v "$a" >/dev/null || die "required command not found: $a"
    done
    unshare -rn true 2>/dev/null || die "unprivileged user+net namespaces are not available (unshare -rn failed)"

    WORK=$(mktemp -d "${TMPDIR:-/tmp}/netns-test.XXXXXX") || die "mktemp failed"
    if [ "${KEEP_WORK:-0}" = 1 ]; then echo "work dir kept: $WORK"
    else trap 'rm -rf "$WORK"' EXIT; fi
    chmod 700 "$WORK"
    : > "$WORK/results"
    write_helper "$WORK/nshelper.py"
    export WORK LAN IN FWD VERBOSE

    echo "rules file: $rules"
    echo "variant:    ALLOW_LAN=$( ((LAN)) && echo yes || echo no) ALLOW_INBOUND=$( ((IN)) && echo yes || echo no) BLOCK_FORWARD=$( ((FWD)) && echo yes || echo no)"

    run_ns main "$rules"
    for a in fresh preloaded reload; do
        run_ns prio "$rules" "$a"
    done

    if ((experiment)); then
        section "[11-exp] EXPERIMENT: output chain priority vs conntrack (copies of the rules file)"
        info "conntrack's own output hook has priority -200 (NF_IP_PRI_CONNTRACK)."
        local p f
        for p in -200 -199; do
            f="$WORK/rules-prio$p.nft"
            sed -E "s/(hook output priority )[^;]+;/\1$p;/" "$rules" > "$f"
            grep -q "hook output priority $p;" "$f" || die "could not rewrite output priority"
            for a in fresh preloaded reload; do
                EXP_PRIO=$p run_ns prio "$f" "$a"
            done
        done
    fi

    local pass fail warn xfail
    pass=$(grep -c '^PASS$' "$WORK/results"); fail=$(grep -c '^FAIL$' "$WORK/results")
    warn=$(grep -c '^WARN$' "$WORK/results"); xfail=$(grep -c '^XFAIL$' "$WORK/results")
    printf '\nSUMMARY: %s PASS, %s FAIL, %s WARN, %s XFAIL\n' "$pass" "$fail" "$warn" "$xfail"
    [ "$fail" -eq 0 ]
}

run_ns() {  # ROLE RULES [SCENARIO]
    local rc
    timeout -k 5 "$NS_TIMEOUT" unshare -rnpfm --mount-proc --kill-child \
        bash "$SELF" --inner "$@" < /dev/null
    rc=$?
    if [ "$rc" -ne 0 ] && [ "$rc" -ne 1 ]; then
        record FAIL harness "namespace run '$*' aborted (exit $rc$([ "$rc" -eq 124 ] && echo ', timeout'))"
    fi
}

# ============================================================================ inner
inW() { nsenter -t "$WPID" -n -- "$@"; }
inC() { nsenter -t "$CPID" -n -- "$@"; }
# helper invocations with a hard outer timeout (the helper has its own, shorter one)
H() { timeout 5 "${PY[@]}" "$@" --timeout "$T"; }
W() { timeout 5 nsenter -t "$WPID" -n -- "${PY[@]}" "$@" --timeout "$T"; }
C() { timeout 5 nsenter -t "$CPID" -n -- "${PY[@]}" "$@" --timeout "$T"; }
ping_h() { timeout 4 ping -n -q -c1 -W1 "$@" >/dev/null 2>&1; }
ping_w() { timeout 4 nsenter -t "$WPID" -n -- ping -n -q -c1 -W1 "$@" >/dev/null 2>&1; }

cleanup() {
    # SIGKILL: background jobs may inherit an ignored SIGTERM from the caller.
    # (Leaving the pid namespace would kill them anyway; this just makes it prompt.)
    local p
    for p in $(jobs -p); do kill -KILL "$p" 2>/dev/null; done
}

wait_file() {  # FILE SECONDS
    local i n=$(( ${2:-5} * 20 ))
    for ((i = 0; i < n; i++)); do [ -e "$1" ] && return 0; sleep 0.05; done
    return 1
}

newns() {  # VAR: start a process holding a new netns, store its pid in VAR
    local -n _pid=$1
    unshare -n sleep 100000 </dev/null >/dev/null 2>&1 &
    _pid=$!
    local i self
    self=$(readlink /proc/self/ns/net)
    for ((i = 0; i < 100; i++)); do
        [ "$(readlink "/proc/$_pid/ns/net" 2>/dev/null)" != "$self" ] &&
            [ -n "$(readlink "/proc/$_pid/ns/net" 2>/dev/null)" ] && return 0
        sleep 0.02
    done
    return 1
}

sysctl_w() { echo "$2" > "/proc/sys/$1"; }   # KEY VALUE (current netns)

topo_links() {  # runs in a subshell with set -e
    sysctl_w net/ipv6/conf/default/accept_dad 0
    sysctl_w net/ipv6/conf/all/accept_dad 0
    sysctl_w net/ipv4/conf/all/rp_filter 0
    sysctl_w net/ipv4/conf/default/rp_filter 0
    ip link set lo up
    inW sh -c 'for k in all default; do echo 0 > /proc/sys/net/ipv6/conf/$k/accept_dad;
                 echo 0 > /proc/sys/net/ipv4/conf/$k/rp_filter; done'
    inC sh -c 'echo 0 > /proc/sys/net/ipv6/conf/default/accept_dad'

    ip link add eth0 type veth peer name w-eth0
    ip link add ppp0 type veth peer name w-ppp0
    ip link add ctr0 type veth peer name c-eth0
    ip link set w-eth0 netns "$WPID"
    ip link set w-ppp0 netns "$WPID"
    ip link set c-eth0 netns "$CPID"

    # host
    ip addr add 198.51.100.2/24 dev eth0
    ip addr add 192.168.1.2/24 dev eth0
    ip -6 addr add 2001:db8:1::2/64 dev eth0 nodad
    ip -6 addr add fd00:1::2/64 dev eth0 nodad
    ip -6 addr add fe80::2/64 dev eth0 nodad
    ip addr add 100.64.0.2/30 dev ppp0
    ip addr add 172.17.0.1/16 dev ctr0
    ip -6 addr add fd17::1/64 dev ctr0 nodad
    ip link set eth0 up; ip link set ppp0 up; ip link set ctr0 up
    ip route add default via 198.51.100.1 dev eth0
    ip route add 198.19.0.0/24 via 100.64.0.1 dev ppp0
    ip -6 route add default via 2001:db8:1::1 dev eth0
    sysctl_w net/ipv4/ip_forward 1
    sysctl_w net/ipv6/conf/all/forwarding 1

    # world
    inW sh -e -c '
        ip link set lo up
        for a in 203.0.113.5 198.18.0.1 198.19.0.1; do ip addr add $a/32 dev lo; done
        ip -6 addr add 2001:db8:ffff::1/128 dev lo
        ip addr add 198.51.100.1/24 dev w-eth0
        ip addr add 192.168.1.1/24 dev w-eth0
        ip -6 addr add 2001:db8:1::1/64 dev w-eth0 nodad
        ip -6 addr add fd00:1::1/64 dev w-eth0 nodad
        ip -6 addr add fe80::1/64 dev w-eth0 nodad
        ip addr add 100.64.0.1/30 dev w-ppp0
        ip link set w-eth0 up; ip link set w-ppp0 up
        # replies to the "container" come back through the tunnel side, like a VPN
        # with NAT would deliver them; IPv6 has no tunnel, so it returns via eth0
        ip route add 172.17.0.0/16 via 100.64.0.2 dev w-ppp0
        ip -6 route add fd17::/64 via 2001:db8:1::2 dev w-eth0'

    # container
    inC sh -e -c '
        ip link set lo up
        ip addr add 172.17.0.2/16 dev c-eth0
        ip -6 addr add fd17::2/64 dev c-eth0 nodad
        ip link set c-eth0 up
        ip route add default via 172.17.0.1
        ip -6 route add default via fd17::1'
}

topo_up() {
    newns WPID || return 1
    newns CPID || return 1
    ( set -e; topo_links )   # not in an if/|| context, so set -e really applies
    [ $? -eq 0 ] || return 1

    # servers
    "${PY[@]}" serve --tcp 9000 --udp 9000 --ready "$RUN/ready-h" --lifetime "$NS_TIMEOUT" \
        </dev/null >/dev/null 2>"$RUN/serve-h.err" &
    nsenter -t "$WPID" -n -- "${PY[@]}" serve --tcp 53,853,8080 \
        --udp 53,853,500,4500,1701,67,547,9999 --push-tcp 8081 --push-udp 9998 \
        --trigger "$RUN/trigger" --resdir "$RUN" --ready "$RUN/ready-w" --lifetime "$NS_TIMEOUT" \
        </dev/null >/dev/null 2>"$RUN/serve-w.err" &
    wait_file "$RUN/ready-h" 5 && wait_file "$RUN/ready-w" 5 || {
        cat "$RUN"/serve-*.err >&2; return 1; }
    # links up + no tentative addresses
    local i
    for ((i = 0; i < 60; i++)); do
        [ -z "$(ip -6 addr show tentative)$(inW ip -6 addr show tentative)" ] &&
            grep -q LOWER_UP <<<"$(ip link show eth0)" && break
        sleep 0.05
    done
    return 0
}

start_inner() {  # common start of every namespace run
    [ "$(id -u)" = 0 ] || die "inner part must run as namespace root"
    # SAFETY: only proceed inside a brand-new, empty network namespace
    if [ "$(ip -o link show | wc -l)" -ne 1 ] || [ -n "$(nft list ruleset 2>/dev/null)" ]; then
        die "refusing to run: this does not look like a fresh empty network namespace"
    fi
    RUN=$(mktemp -d "$WORK/run.XXXXXX")
    PY=(python3 -I "$WORK/nshelper.py")
    trap cleanup EXIT
    topo_up > "$RUN/topo.log" 2>&1
    if [ $? -ne 0 ]; then
        record FAIL setup "building test topology failed" "$(tail -3 "$RUN/topo.log" | tr '\n' ' ')"
        exit 1
    fi
}

# ---------------------------------------------------------------- probes
PHASE=rules
BASE_OK=0
BASE_N=0

# probe ID EXPECT DESC CMD...   EXPECT: allow | block | block? (block?: WARN if allowed)
probe() {
    local id=$1 exp=$2 desc=$3 out rc got
    shift 3
    out=$("$@" 2>&1); rc=$?
    out=${out##*$'\n'}
    [ "$rc" -eq 124 ] && out="hard timeout"
    if [ "$rc" -eq 0 ]; then got=allow; else got=block; fi
    if [ "$PHASE" = baseline ]; then
        BASE_N=$((BASE_N + 1))
        if [ "$got" = allow ]; then BASE_OK=$((BASE_OK + 1))
        else record FAIL "baseline" "$desc: does not work even WITHOUT rules (topology problem)" "$out"; fi
        return
    fi
    local word; [ "$got" = allow ] && word=allowed || word=blocked
    case $exp in
        allow|block)
            if [ "$got" = "$exp" ]; then record PASS "$id" "$desc: $word" "$out"
            else record FAIL "$id" "$desc: expected ${exp}ed, got $word" "$out"; fi ;;
        'block?')
            if [ "$got" = block ]; then record PASS "$id" "$desc: blocked" "$out"
            else record WARN "$id" "$desc: allowed (permitted by the spec ruleset)" "$out"
                 [ -n "${NOTE:-}" ] && info "note: $NOTE"; fi ;;
    esac
}

yes_allow() { [ "$1" = 1 ] && echo allow || echo block; }

nd_host() {   # host must send NS and accept NA to reach an on-link neighbour
    ip -6 neigh flush dev eth0 >/dev/null 2>&1
    H udp 2001:db8:1::1 547 --sport 546
}
nd_world() {  # world resolves host: host must send NA
    inW ip -6 neigh flush dev w-eth0 >/dev/null 2>&1
    W udp 2001:db8:1::2 9 >/dev/null 2>&1
    sleep 0.2
    local st; st=$(inW ip -6 neigh show 2001:db8:1::2 dev w-eth0)
    echo "world neighbour entry: ${st:-none}"
    [[ $st == *REACHABLE* || $st == *STALE* || $st == *DELAY* || $st == *PROBE* ]]
}
ll_tcp() { ip -6 neigh flush dev eth0 >/dev/null 2>&1; H tcp "$@"; }

all_probes() {
    local lan inb fwdb
    lan=$(yes_allow "$LAN"); inb=$(yes_allow "$IN")
    fwdb=$( ((FWD)) && echo block || echo allow)

    section "[2] host -> internet via eth0 must be blocked"
    probe 2 block "TCP 198.18.0.1:8080"                H tcp 198.18.0.1 8080
    probe 2 block "UDP 198.18.0.1:9999"                H udp 198.18.0.1 9999
    probe 2 block "ICMP echo 198.18.0.1"               ping_h 198.18.0.1
    probe 2 block "DNS UDP 198.18.0.1:53"              H udp 198.18.0.1 53
    probe 2 block "DNS TCP 198.18.0.1:53"              H tcp 198.18.0.1 53
    probe 2 block "TCP 198.51.100.1:8080 (default gateway, public address)" H tcp 198.51.100.1 8080

    section "[3] host -> VPN server 203.0.113.5 via eth0: only the VPN itself (IKE, NAT-T, L2TP; ESP is not probed)"
    probe 3 allow "UDP 203.0.113.5:500 (IKE)"          H udp 203.0.113.5 500
    probe 3 allow "UDP 203.0.113.5:4500 (NAT-T)"       H udp 203.0.113.5 4500
    probe 3 allow "UDP 203.0.113.5:1701 (L2TP)"        H udp 203.0.113.5 1701
    probe 3 block "TCP 203.0.113.5:8080 (not VPN)"     H tcp 203.0.113.5 8080
    probe 3 block "DNS UDP 203.0.113.5:53 (DNS to the server's public address, outside the tunnel)" H udp 203.0.113.5 53
    probe 3 block "ICMP echo 203.0.113.5"              ping_h 203.0.113.5

    section "[4] host -> anything via ppp0 must be allowed"
    probe 4 allow "TCP 198.19.0.1:8080 via ppp0"       H tcp 198.19.0.1 8080
    probe 4 allow "UDP 198.19.0.1:9999 via ppp0"       H udp 198.19.0.1 9999
    probe 4 allow "DNS UDP 198.19.0.1:53 via ppp0"     H udp 198.19.0.1 53
    probe 4 allow "ICMP echo 198.19.0.1 via ppp0"      ping_h 198.19.0.1

    section "[5] LAN 192.168.1.1 (ALLOW_LAN=$( ((LAN)) && echo yes || echo no))"
    probe 5 "$lan" "TCP 192.168.1.1:8080"              H tcp 192.168.1.1 8080
    probe 5 "$lan" "UDP 192.168.1.1:9999"              H udp 192.168.1.1 9999
    probe 5 "$lan" "ICMP echo 192.168.1.1"             ping_h 192.168.1.1
    probe 5 block "DNS UDP 192.168.1.1:53"             H udp 192.168.1.1 53
    probe 5 block "DNS TCP 192.168.1.1:53"             H tcp 192.168.1.1 53
    probe 5 block "DoT TCP 192.168.1.1:853"            H tcp 192.168.1.1 853
    probe 5 block "UDP 192.168.1.1:853"                H udp 192.168.1.1 853

    section "[6] inbound (ALLOW_INBOUND=$( ((IN)) && echo yes || echo no)): world connects to host"
    probe 6 "$inb" "world -> host TCP 198.51.100.2:9000, reply"      W tcp 198.51.100.2 9000
    probe 6 "$inb" "world -> host TCP [2001:db8:1::2]:9000, reply"   W tcp 2001:db8:1::2 9000
    probe 6 "$inb" "world -> host UDP 198.51.100.2:9000, reply"      W udp 198.51.100.2 9000
    probe 6 "$inb" "world -> host ICMP echo 198.51.100.2, reply"     ping_w 198.51.100.2
    probe 6 block  "host -> world TCP 198.51.100.1:8080 (host-initiated, same peer)" H tcp 198.51.100.1 8080

    section "[8] DHCP"
    probe 8 allow "UDP 68->67 unicast 198.51.100.1"                  H udp 198.51.100.1 67 --sport 68
    probe 8 allow "UDP 68->67 broadcast 255.255.255.255 on eth0"     H udp 255.255.255.255 67 --sport 68 --bcast --dev eth0
    probe 8 allow "DHCPv6 UDP 546->547 [2001:db8:1::1]"              H udp 2001:db8:1::1 547 --sport 546
    probe 8 block "UDP 12345->67 198.51.100.1 (not a DHCP client port)" H udp 198.51.100.1 67 --sport 12345
    NOTE="the DHCP rules do not restrict the destination: any root process can send UDP 68->67 / 546->547 to any internet host outside the VPN"
    probe 8 'block?' "UDP 68->67 to INTERNET host 198.18.0.1"        H udp 198.18.0.1 67 --sport 68
    probe 8 'block?' "UDP 546->547 to INTERNET host [2001:db8:ffff::1]" H udp 2001:db8:ffff::1 547 --sport 546
    NOTE=""

    section "[9] IPv6"
    probe 9 block "TCP [2001:db8:ffff::1]:8080 (global)"             H tcp 2001:db8:ffff::1 8080
    probe 9 block "UDP [2001:db8:ffff::1]:9999 (global)"             H udp 2001:db8:ffff::1 9999
    probe 9 block "ICMPv6 echo 2001:db8:ffff::1"                     ping_h -6 2001:db8:ffff::1
    probe 9 block "TCP [2001:db8:1::1]:8080 (on-link global gateway)" H tcp 2001:db8:1::1 8080
    probe 9 allow "ND: host resolves on-link neighbour (NS out, NA in; carried by DHCPv6 546->547)" nd_host
    probe 9 allow "ND: host answers neighbour solicitation from world (NA out)" nd_world
    probe 9 "$lan" "TCP [fe80::1%eth0]:8080 (link-local, after neighbour flush)" ll_tcp fe80::1%eth0 8080
    probe 9 "$lan" "TCP [fd00:1::1]:8080 (ULA)"                      H tcp fd00:1::1 8080
    probe 9 block "DNS UDP [fd00:1::1]:53"                           H udp fd00:1::1 53
    probe 9 block "DNS TCP [fd00:1::1]:53"                           H tcp fd00:1::1 53
    probe 9 block "DoT TCP [fe80::1%eth0]:853"                       H tcp fe80::1%eth0 853

    section "[10] loopback"
    probe 10 allow "TCP 127.0.0.1:9000"                              H tcp 127.0.0.1 9000
    probe 10 allow "UDP 127.0.0.1:9000"                              H udp 127.0.0.1 9000
    probe 10 allow "TCP [::1]:9000"                                  H tcp ::1 9000
    probe 10 allow "TCP 198.51.100.2:9000 (own eth0 address, routed via lo)" H tcp 198.51.100.2 9000
    probe 10 allow "ICMP echo 127.0.0.1"                             ping_h 127.0.0.1

    section "[F] forwarded traffic from container ns 172.17.0.2 (BLOCK_FORWARD=$( ((FWD)) && echo yes || echo no))"
    probe F "$fwdb" "container -> TCP 198.18.0.1:8080 via eth0"      C tcp 198.18.0.1 8080
    probe F "$fwdb" "container -> TCP [2001:db8:ffff::1]:8080 via eth0" C tcp 2001:db8:ffff::1 8080
    probe F allow   "container -> TCP 198.19.0.1:8080 via ppp0"      C tcp 198.19.0.1 8080
    probe F "$( ((LAN || !FWD)) && echo allow || echo block)" "container -> TCP 192.168.1.1:8080 (LAN)" C tcp 192.168.1.1 8080
    if ((FWD && LAN)); then
        NOTE="the forward chain has no DNS drop like the output chain: containers/VMs can use the router's DNS outside the VPN"
        probe F 'block?' "container -> DNS UDP 192.168.1.1:53 (router DNS, bypasses VPN)" C udp 192.168.1.1 53
        NOTE=""
    else
        probe F "$fwdb" "container -> DNS UDP 192.168.1.1:53"        C udp 192.168.1.1 53
    fi
}

# ---------------------------------------------------------------- pre-existing flows
hold_start() {  # NS(H|W) NAME ARGS...  (runs `nshelper hold ARGS` in background)
    local ns=$1 name=$2; shift 2
    if [ "$ns" = H ]; then
        timeout 150 "${PY[@]}" hold "$@" --trigger "$RUN/trigger" --result "$RUN/$name" \
            </dev/null >/dev/null 2>&1 &
    else
        timeout 150 nsenter -t "$WPID" -n -- "${PY[@]}" hold "$@" --trigger "$RUN/trigger" \
            --result "$RUN/$name" </dev/null >/dev/null 2>&1 &
    fi
}

holds_start() {  # ID
    hold_start H h-client tcp client-first 198.18.0.1 8080   # host speaks first afterwards
    hold_start H h-push   tcp server-first 198.18.0.1 8081   # internet server speaks first
    hold_start H h-pushu  udp server-first 198.18.0.1 9998   # same, UDP (QUIC-like)
    hold_start W w-client tcp client-first 198.51.100.2 9000 # inbound connection
    local f ok=0
    for f in h-client h-push h-pushu w-client; do
        if wait_file "$RUN/$f.setup" 5 && [ "$(cat "$RUN/$f.setup")" = OK ]; then :; else
            record FAIL "$1" "could not establish pre-existing flow $f before loading rules" \
                "$(cat "$RUN/$f.setup" 2>/dev/null)"; ok=1
        fi
    done
    return $ok
}

holds_check() {  # PREFIX(=ID)
    local id=$1 r
    touch "$RUN/trigger"
    for r in h-client push-tcp push-udp w-client; do wait_file "$RUN/$r" 6; done
    hres() { cat "$RUN/$1" 2>/dev/null || echo "no result"; }
    r=$(hres h-client)
    if [[ $r == DEAD* ]]; then record PASS "$id" "host-initiated TCP opened before load, host sends next: cut" "$r"
    else record FAIL "$id" "host-initiated TCP opened before load, host sends next: still works" "$r"; fi
    # With ALLOW_INBOUND=yes conntrack may pick such a flow up mid-stream with the remote
    # side as originator, and "ct direction reply" lets the host answer: known limitation.
    local leak=FAIL; ((IN)) && leak=XFAIL
    r=$(hres push-tcp)
    if [[ $r == DEAD* ]]; then record PASS "$id" "host-initiated TCP opened before load, server sends next: cut" "$r"
    else record "$leak" "$id" "host-initiated TCP opened before load, server sends next: host still answers via eth0 (leak)" "$r"; fi
    r=$(hres push-udp)
    if [[ $r == DEAD* ]]; then record PASS "$id" "host-initiated UDP flow opened before load, server sends next: cut" "$r"
    else record "$leak" "$id" "host-initiated UDP flow opened before load, server sends next: host still answers via eth0 (leak)" "$r"; fi
    r=$(hres w-client)
    if ((IN)); then
        if [ "$r" = ALIVE ]; then record PASS "$id" "inbound TCP opened before load: keeps working (ALLOW_INBOUND)" "$r"
        else record WARN "$id" "inbound TCP opened before load: cut (not a leak; the spec does not promise it survives)" "$r"; fi
    else
        if [[ $r == DEAD* ]]; then record PASS "$id" "inbound TCP opened before load: cut (ALLOW_INBOUND=no)" "$r"
        else record FAIL "$id" "inbound TCP opened before load: still works with ALLOW_INBOUND=no" "$r"; fi
    fi
}

# ---------------------------------------------------------------- nft helpers
FOREIGN='table inet other {
    set keep { type ipv4_addr; elements = { 192.0.2.1 } }
    chain out {
        type filter hook output priority 10; policy accept;
        ip daddr 192.0.2.1 counter
    }
}'
CT_TABLE='table inet ctuser {
    chain out {
        type filter hook output priority 0; policy accept;
        ct state new counter
    }
}'
# canonical listing: no handles, no counter values
canon() { nft list table inet "$1" 2>/dev/null | sed -E 's/counter packets [0-9]+ bytes [0-9]+/counter/'; }

suite_main() {
    local rules=$1 rc out a b
    section "[0] baseline: every probe must work before any rules are loaded"
    PHASE=baseline; all_probes > "$RUN/baseline.log"; PHASE=rules
    grep -v '^$\|^==' "$RUN/baseline.log"
    if [ "$BASE_OK" -eq "$BASE_N" ]; then record PASS 0 "baseline: $BASE_OK/$BASE_N probes work without rules"
    else record FAIL 0 "baseline: only $BASE_OK/$BASE_N probes work without rules; results below are unreliable"; fi

    section "[1] loading the rules file"
    out=$(nft -c -f "$rules" 2>&1); rc=$?
    [ $rc -eq 0 ] && record PASS 1 "nft -c -f (syntax check)" || record FAIL 1 "nft -c -f fails" "$out"
    if grep -Eq '^[[:space:]]*flush[[:space:]]+ruleset' "$rules"; then
        record FAIL 1 "file contains 'flush ruleset' (would destroy other tables)"
    else record PASS 1 "file has no 'flush ruleset'"; fi
    nft -f - <<< "$FOREIGN" || record FAIL 1 "could not create the foreign test table"
    a=$(canon other)
    holds_start 7

    nft list table inet vpn_killswitch >/dev/null 2>&1 && record FAIL 1 "table exists before first load?!"
    out=$(nft -f "$rules" 2>&1); rc=$?
    [ $rc -eq 0 ] && record PASS 1 "first load (table absent): nft -f succeeds" \
                  || record FAIL 1 "first load (table absent): nft -f fails" "$out"
    # не «nft … | grep -q»: при pipefail grep выходит раньше, nft получает SIGPIPE (код 141)
    if grep -q 'hook output .*policy drop' <<<"$(nft list chain inet vpn_killswitch output 2>/dev/null)"; then
        record PASS 1 "table inet vpn_killswitch with output chain (policy drop) exists"
    else record FAIL 1 "table inet vpn_killswitch / output chain with policy drop missing"; fi
    if grep -q '203\.0\.113\.5' <<<"$(nft list set inet vpn_killswitch vpn_servers 2>/dev/null)"; then
        record PASS 1 "set vpn_servers contains 203.0.113.5 (test fixture requirement)"
    else record FAIL 1 "set vpn_servers does not contain 203.0.113.5 - generate the file with that server"; fi
    [ "$(canon other)" = "$a" ] && record PASS 1 "foreign table inet other unchanged after first load" \
                                || record FAIL 1 "foreign table inet other changed/removed by first load"
    b=$(canon vpn_killswitch)

    out=$(nft -f "$rules" 2>&1); rc=$?
    [ $rc -eq 0 ] && record PASS 1 "second load (replace): nft -f succeeds" \
                  || record FAIL 1 "second load (replace): nft -f fails" "$out"
    [ "$(canon vpn_killswitch)" = "$b" ] && record PASS 1 "table identical after replace (no duplicated rules)" \
                                         || record FAIL 1 "table differs after replace (duplicated/lost rules?)"
    [ "$(canon other)" = "$a" ] && record PASS 1 "foreign table inet other unchanged after second load" \
                                || record FAIL 1 "foreign table inet other changed/removed by second load"
    [ "$(nft list tables | grep -c 'inet vpn_killswitch$')" -eq 1 ] \
        && record PASS 1 "exactly one table inet vpn_killswitch" || record FAIL 1 "table count != 1"
    if nft list chain inet vpn_killswitch forward >/dev/null 2>&1; then
        ((FWD)) && record PASS 1 "forward chain present (BLOCK_FORWARD=yes)" \
                || record FAIL 1 "forward chain present but --no-block-forward given"
    else
        ((FWD)) && record FAIL 1 "forward chain missing (BLOCK_FORWARD=yes)" \
                || record PASS 1 "no forward chain (BLOCK_FORWARD=no)"
    fi
    info "note: all checks below run after the SECOND load (state after a repeated ./on)"

    section "[7] connections established BEFORE loading the rules"
    holds_check 7

    all_probes
}

# prio scenario: fresh | preloaded | reload ; checks inbound replies and pickup leaks
suite_prio() {
    local rules=$1 sc=$2 label id
    if [ -n "${EXP_PRIO:-}" ]; then id="11-exp prio $EXP_PRIO $sc"; label="EXPERIMENT priority $EXP_PRIO, $sc"
    else id="11 $sc"; label="conntrack ordering scenario '$sc'"; fi
    case $sc in
        fresh) section "[$id] $label: rules are the first conntrack user in a fresh netns" ;;
        preloaded) section "[$id] $label: another table using ct was loaded first (like ufw/docker)" ;;
        reload) section "[$id] $label: rules file loaded twice (repeated ./on, service restart)" ;;
    esac
    [ "$sc" = preloaded ] && nft -f - <<< "$CT_TABLE"
    holds_start "$id"
    nft -f "$rules" || { record FAIL "$id" "nft -f failed"; return; }
    [ "$sc" = reload ] && { nft -f "$rules" || { record FAIL "$id" "second nft -f failed"; return; }; }
    probe "$id" block "host -> internet TCP 198.18.0.1:8080 (sanity: rules active)" H tcp 198.18.0.1 8080
    local inb; inb=$(yes_allow "$IN")
    probe "$id" "$inb" "world -> host TCP 198.51.100.2:9000, reply"     W tcp 198.51.100.2 9000
    probe "$id" "$inb" "world -> host TCP [2001:db8:1::2]:9000, reply"  W tcp 2001:db8:1::2 9000
    probe "$id" "$inb" "world -> host UDP 198.51.100.2:9000, reply"     W udp 198.51.100.2 9000
    holds_check "$id"
}

inner() {
    local role=$1; shift
    start_inner
    case $role in
        main) suite_main "$@" ;;
        prio) suite_prio "$@" ;;
        *) die "unknown inner role $role" ;;
    esac
    exit 0
}

# ============================================================================ main
if [ "${1:-}" = --inner ]; then
    shift
    inner "$@"
else
    outer "$@"
fi
