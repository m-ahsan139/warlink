#!/usr/bin/env python3
"""Real-traffic tests for the engine, on Linux network namespaces (run as root).

Each PC sits behind its own router with its own NAT, on a simulated internet:
    pc --192.168.1.0/24-- router --198.51.100.0/24-- internet switch -- server
Traffic is real: kernel TUN adapters, ping, UDP and TCP through the tunnels.
"""
import json, os, re, signal, subprocess as sp, sys, tempfile, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); CLI, SRV = (f"{ROOT}/target/release/warlink-{x}" for x in ("cli", "server"))
T = tempfile.mkdtemp(prefix="wl"); PROCS, NS, RESULTS = [], [], []
def sh(c, check=True): return sp.run(c, shell=True, check=check, capture_output=True, text=True).stdout.strip()
def ns(n, c, check=True): return sh(f"ip netns exec {n} {c}", check)
def add(n): sh(f"ip netns add {n}"); NS.append(n); ns(n, "ip link set lo up"); return n
def ok(name, good, note=""): RESULTS.append((name, bool(good), note)); print(("PASS " if good else "FAIL ") + name + (f"  [{note}]" if note else ""), flush=True)

SK, PK = sh(f"{CLI} signkey").split()
def netem():
    r = sp.run("ip netns add nt && ip netns exec nt tc qdisc add dev lo root netem delay 1ms", shell=True, capture_output=True); sh("ip netns del nt", False); return r.returncode == 0
NETEM = netem()  # not every kernel can add delay
def internet():
    add("inet"); ns("inet", "ip link add br0 type bridge"); ns("inet", "ip link set br0 up"); wan("srv", "198.51.100.1"); server()
def server():
    p = sp.Popen(["ip", "netns", "exec", "srv", SRV], env={**os.environ, "WARLINK_TICKET_PUBLIC_KEY": PK}, stdout=open(f"{T}/server.log", "a"), stderr=sp.STDOUT); PROCS.append(p); time.sleep(.5); return p
def wan(n, ip, ms=0):
    add(n); sh(f"ip link add w-{n} netns inet type veth peer name wan netns {n}"); ns("inet", f"ip link set w-{n} master br0"); ns("inet", f"ip link set w-{n} up"); ns(n, f"ip addr add {ip}/24 dev wan"); ns(n, "ip link set wan up")
    if ms and NETEM: ns(n, f"tc qdisc add dev wan root netem delay {ms}ms"); ns("inet", f"tc qdisc add dev w-{n} root netem delay {ms}ms")

class PC:
    def __init__(s, i, nat="cone", ms=8, net="WL-TEST-0001", router=None):
        s.i, s.n, s.r, s.vip, s.net, s.nat = i, f"pc{i}", router or f"r{i}", f"10.87.5.{i}", net, nat
        if not router:
            wan(s.r, f"198.51.100.{10+i}", ms); ns(s.r, "sysctl -qw net.ipv4.ip_forward=1"); ns(s.r, "ip link add lan type bridge"); ns(s.r, "ip addr add 192.168.1.1/24 dev lan"); ns(s.r, "ip link set lan up")
            ns(s.r, f"iptables -t nat -A POSTROUTING -o wan -j MASQUERADE {'--random-fully' if nat=='symmetric' else ''}"); ns(s.r, "iptables -A INPUT -i wan -m conntrack ! --ctstate ESTABLISHED,RELATED -j DROP"); ns(s.r, "iptables -P FORWARD DROP"); ns(s.r, "iptables -A FORWARD -i lan -j ACCEPT"); ns(s.r, "iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT")
        add(s.n); sh(f"ip link add l{i} netns {s.r} type veth peer name eth0 netns {s.n}"); ns(s.r, f"ip link set l{i} master lan"); ns(s.r, f"ip link set l{i} up"); ns(s.n, f"ip addr add 192.168.1.{100+i}/24 dev eth0"); ns(s.n, "ip link set eth0 up"); ns(s.n, "ip route add default via 192.168.1.1")
        s.sk, s.pk = sh(f"{CLI} device").split(); s.tf, s.sf = f"{T}/{s.n}.ticket", f"{T}/{s.n}.json"; s.ticket()
    def ticket(s, ttl=3600, key=SK, vip=None): open(s.tf, "w").write(sh(f"{CLI} ticket {key} {s.net} dev{s.i} PC{s.i} {vip or s.vip} {s.pk} {ttl}"))
    def up(s):
        if os.path.exists(s.sf): os.remove(s.sf)
        s.p = sp.Popen(["ip", "netns", "exec", s.n, CLI, "up", s.tf, "ws://198.51.100.1:41821/ws", PK, s.sk, "wl0", s.sf], stdout=sp.DEVNULL, stderr=open(f"{T}/{s.n}.log", "a")); PROCS.append(s.p); return s
    def down(s): s.p.send_signal(signal.SIGTERM); s.p.wait(5)
    def st(s):
        try: return json.load(open(s.sf))
        except Exception: return {"peers": [], "state": None}
    def peer(s, o): return next((p for p in s.st()["peers"] if p["ip"] == o.vip), {})
    def linked(s, o, path=None): p = s.peer(o); return p.get("state") == "connected" and (path is None or p.get("path") == path)
    def ping(s, o, n=10): # returns loss %, average ms
        r = ns(s.n, f"ping -n -q -c {n} -i 0.1 -W 2 {o.vip}", False); l = re.search(r"([\d.]+)% packet loss", r); a = re.search(r"= [\d.]+/([\d.]+)/", r); return float(l[1]) if l else 100, float(a[1]) if a else None
def wait(f, t=20):
    z = time.time()
    while time.time() - z < t:
        if f(): return time.time() - z
        time.sleep(.1)
def udp_check(a, b, dst, n=20):
    recv = "import socket,sys\ns=socket.socket(2,2);s.bind((\"\",28960));s.settimeout(4);k=0\ntry:\n while k<%d: d,f=s.recvfrom(2000);k+=1\nexcept OSError: pass\nprint(k,f[0] if k else None)" % n
    send = "import socket,time\ns=socket.socket(2,2);s.setsockopt(1,6,1)\nfor i in range(%d): s.sendto(b\"getinfo\",(\"%s\",28960));time.sleep(.02)" % (n, dst)
    p = sp.Popen(["ip", "netns", "exec", b.n, "python3", "-c", recv], stdout=sp.PIPE, text=True); time.sleep(.4); sp.run(["ip", "netns", "exec", a.n, "python3", "-c", send], check=True); return p.communicate()[0].split()
def cleanup():
    for p in PROCS:
        if p.poll() is None: p.kill()
    for n in NS: sh(f"ip netns del {n}", False)

def two():
    a, b = PC(1).up(), PC(2).up(); t = wait(lambda: a.linked(b, "direct") and b.linked(a, "direct")); ok("two PCs behind separate NATs connect directly", t, f"{t and round(t,1)} s")
    l, ms = a.ping(b, 30); ok("ping through the tunnel", l == 0, f"{ms} ms, link delay is {32 if NETEM else 0} ms, loss {l}%")
    wait(lambda: a.peer(b).get("loss_pct") is not None, 15); p = a.peer(b); ok("app shows measured ping, jitter and loss", p.get("ping_ms") and abs(p["ping_ms"] - ms) < 6 and p["loss_pct"] == 0, f"{p.get('ping_ms') or 0:.1f} ms, jitter {p.get('jitter_ms') or 0:.1f}, loss {p.get('loss_pct')}")
    k = udp_check(a, b, b.vip); ok("game UDP traffic arrives", k[0] == "20", f"{k[0]}/20 from {k[1]}")
    ns(a.n, "ip route add 255.255.255.255 dev wl0", False); k = udp_check(a, b, "255.255.255.255"); ok("LAN broadcast (server search) reaches the other PC", k[0] == "20" and k[1] == a.vip, f"{k[0]}/20")
    k = udp_check(a, b, "10.87.5.255"); ok("subnet broadcast reaches the other PC", k[0] == "20", f"{k[0]}/20")
    cap = sp.Popen(["ip", "netns", "exec", "inet", "tcpdump", "-i", "any", "-w", f"{T}/x.pcap", "udp"], stderr=sp.DEVNULL); time.sleep(1); ns(a.n, f"ping -c 5 -i .1 -p 5741524c494e4b {b.vip}"); time.sleep(.5); cap.terminate(); cap.wait(); raw = open(f"{T}/x.pcap", "rb").read(); ok("traffic on the internet is unreadable (encrypted)", len(raw) > 1000 and b"WARLINK" not in raw, f"{len(raw)} bytes captured")
    h = json.loads(ns("srv", "python3 -c \"import urllib.request as u;print(u.urlopen('http://127.0.0.1:41821/health').read().decode())\"")); r0 = h["relayed_bytes"]; ns(b.n, "iperf3 -s -1 -D"); time.sleep(.3)
    j = json.loads(ns(a.n, f"iperf3 -c {b.vip} -t 3 -J", False) or "{}"); mb = j.get("end", {}).get("sum_received", {}).get("bits_per_second", 0) / 1e6; h = json.loads(ns("srv", "python3 -c \"import urllib.request as u;print(u.urlopen('http://127.0.0.1:41821/health').read().decode())\""))
    ok("direct traffic does not touch the server", mb > 5 and h["relayed_bytes"] - r0 < 20000, f"{mb:.0f} Mbit/s, {h['relayed_bytes']-r0} bytes relayed meanwhile")
    # server away
    global SERVER; SERVER.kill(); time.sleep(6); l, ms2 = a.ping(b); ok("game continues while the server is down", l == 0, f"loss {l}%"); SERVER = server(); t = wait(lambda: a.st().get("server_online") and b.st().get("server_online"), 30); ok("clients return to the server by themselves", t, f"{t and round(t,1)} s"); l, _ = a.ping(b); ok("still connected after that", l == 0)
    # direct path blocked mid-game
    ns("r1", f"iptables -I FORWARD -d 198.51.100.12 -j DROP"); ns("r1", f"iptables -I FORWARD -s 198.51.100.12 -j DROP"); t = wait(lambda: a.linked(b, "relay") and b.linked(a, "relay"), 15); l, ms3 = a.ping(b, 20); ok("blocked direct path falls back to the relay", t and l == 0, f"after {t and round(t,1)} s, {ms3} ms")
    ns("r1", "iptables -D FORWARD 1"); ns("r1", "iptables -D FORWARD 1"); t = wait(lambda: a.linked(b, "direct") and b.linked(a, "direct"), 20); ok("returns to a direct path when possible", t, f"{t and round(t,1)} s")
    # internet outage
    ns("r2", "ip link set wan down"); time.sleep(12); lost = not a.linked(b); ns("r2", "ip link set wan up"); t = wait(lambda: a.linked(b) and b.linked(a) and a.ping(b, 3)[0] == 0, 40); ok("reconnects after a 12 s internet outage", lost and t, f"{t and round(t,1)} s")
    # removal
    # its connection is still half dead from the outage, the hard case
    open(b.tf, "w").write("DENIED"); bad = ns("srv", f"curl -s -o /dev/null -w %{{http_code}} -d $({CLI} kick {sh(CLI+' signkey').split()[0]} WL-TEST-0001 dev2) http://127.0.0.1:41821/admin/kick"); ok("forged removal order is refused", bad == "401", bad); ns("srv", f"curl -s -d $({CLI} kick {SK} WL-TEST-0001 dev2) http://127.0.0.1:41821/admin/kick")
    cut = wait(lambda: not a.peer(b), 5); t = wait(lambda: b.st()["state"] == "failed", 25); l, _ = a.ping(b, 3); ok("a removed member is cut off", cut and l == 100, f"others drop it after {cut and round(cut,1)} s"); ok("the removed PC is told why", t, f"{t and round(t,1)} s: {b.st().get('error')}")
    b.p.wait(5); time.sleep(1.1); b.ticket(); b.up(); t = wait(lambda: a.linked(b), 20); ok("rejoining after approval works", t, f"{t and round(t,1)} s")
    a.down(); left = "wl0" not in ns(a.n, "ip link"); ok("disconnect removes the adapter", left); b.down()

def security():
    a = PC(3).up(); x = PC(4); other = sh(f"{CLI} signkey").split()[0]; x.ticket(key=other); x.up(); time.sleep(2); ok("forged ticket is refused", x.st()["state"] in ("failed", "connecting", None) and not a.st()["peers"], x.st().get("error") or "")
    x.p.kill(); y = PC(5, net="WL-OTHER-002").up(); time.sleep(5); ok("other networks stay invisible", not a.st()["peers"] and not y.st()["peers"] and y.st()["state"] == "connected")
    good = PC(6); thief = PC(7); open(thief.tf, "w").write(open(good.tf).read()); thief.up(); time.sleep(2); ok("stolen ticket without the device key is refused", thief.st()["state"] == "failed" and not a.st()["peers"], thief.st().get("error") or ""); [z.p.kill() for z in (a, y)]

def relay():
    a, b = PC(8, "symmetric").up(), PC(9, "symmetric").up(); t = wait(lambda: a.linked(b) and b.linked(a)); time.sleep(6); ok("two strict NATs connect through the relay", a.linked(b, "relay") and b.linked(a, "relay"), f"{t and round(t,1)} s, NAT reported {a.st().get('nat')}"); l, ms = a.ping(b, 30); ok("relay carries traffic", l == 0, f"{ms} ms, loss {l}%")
    c = PC(20).up(); t = wait(lambda: c.linked(a) and a.linked(c)); time.sleep(6); ok("strict with ordinary NAT connects", c.linked(a) and c.ping(a)[0] == 0, c.peer(a).get("path")); [z.p.kill() for z in (a, b, c)]

def ten():
    pcs = [PC(i, "symmetric" if i in (30, 31) else "cone", ms=5) for i in range(30, 39)]; pcs.append(PC(39, router="r38")); [p.up() for p in pcs]; pairs = [(a, b) for a in pcs for b in pcs if a is not b]
    t = wait(lambda: all(a.linked(b) for a, b in pairs), 45); time.sleep(8); d = sum(a.linked(b, "direct") for a, b in pairs); ok("10 PCs: all 45 pairs connected", t, f"{t and round(t,1)} s, {d//2} direct, {(len(pairs)-d)//2} relayed")
    jobs = [(a, b, sp.Popen(["ip", "netns", "exec", a.n, "ping", "-n", "-q", "-c", "50", "-i", "0.05", "-W", "2", b.vip], stdout=sp.PIPE, text=True)) for a, b in pairs]; res = [re.search(r"([\d.]+)% packet loss", j.communicate()[0]) for *_, j in jobs]; losses = [float(m[1]) if m else 100 for m in res]; ok("10 PCs: simultaneous traffic on all 90 routes", max(losses) == 0, f"worst loss {max(losses)}%, 4500 pings")
    ok("same house uses the local network", pcs[8].peer(pcs[9]).get("endpoint", "").startswith("192.168.1."), f"{pcs[8].peer(pcs[9]).get('ping_ms') or 0:.2f} ms"); print("     memory per client MB:", round(int(re.search(r"VmRSS:\s+(\d+)", open(f"/proc/{pid(pcs[0])}/status").read())[1]) / 1024, 1))
def pid(p): return p.p.pid

if __name__ == "__main__":
    want = sys.argv[1:] or ["two", "security", "relay", "ten"]
    try:
        internet(); SERVER = PROCS[-1]
        for w in want: print(f"== {w}"); globals()[w]()
    finally: cleanup(); print("logs in", T)
    bad = [r for r in RESULTS if not r[1]]; print(f"{len(RESULTS)-len(bad)}/{len(RESULTS)} passed"); sys.exit(bool(bad))
