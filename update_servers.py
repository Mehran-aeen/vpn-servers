import base64, json, os, socket, subprocess, sys, time, urllib.request, urllib.parse
from datetime import datetime, timezone

XRAY = os.environ.get("XRAY", "xray")
TEST_PORT = 10811
TARGET = 15
MAX_TEST = 500

SOURCES = [
    "https://raw.githubusercontent.com/mahdibland/ShadowsocksAggregator/master/Eternity.txt",
    "https://raw.githubusercontent.com/ripaojiedian/freenode/main/sub",
    "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub",
    "https://raw.githubusercontent.com/freefq/free/master/v2",
]


def log(m):
    print(datetime.now().isoformat(), m, flush=True)


def fetch_text(url):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "vpn-servers/1.0"})
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.read().decode("utf-8", "replace")
    except Exception as e:
        log("fetch failed %s: %s" % (url, e))
        return None


def maybe_b64(text):
    text = text.strip()
    try:
        dec = base64.b64decode(text, validate=False).decode("utf-8")
        if "://" in dec:
            return dec
    except Exception:
        pass
    return text


def parse_ss(uri):
    if "#" in uri:
        uri = uri.split("#", 1)[0]
    body = uri[len("ss://"):]
    if "@" in body:
        creds, hostpart = body.rsplit("@", 1)
        if ":" not in hostpart:
            return None
        host, port = hostpart.rsplit(":", 1)
        port = int(port)
        if ":" not in creds:
            try:
                creds = base64.b64decode(creds + "==").decode("utf-8")
            except Exception:
                return None
        method, password = creds.split(":", 1)
    else:
        try:
            dec = base64.b64decode(body + "==").decode("utf-8")
        except Exception:
            return None
        if "@" not in dec:
            return None
        creds, hostpart = dec.rsplit("@", 1)
        host, port = hostpart.rsplit(":", 1)
        port = int(port)
        method, password = creds.split(":", 1)
    return {"protocol": "shadowsocks", "settings": {"servers": [{"address": host, "port": port, "method": method, "password": password}]}, "streamSettings": {"network": "tcp", "security": "none"}}


def parse_vless(uri):
    p = urllib.parse.urlsplit(uri)
    if not p.hostname or not p.port or not p.username:
        return None
    q = urllib.parse.parse_qs(p.query)
    def get(k, d=""):
        return q.get(k, [d])[0]
    net = get("type", "tcp") or "tcp"
    security = get("security", "none") or "none"
    if security == "reality" and net == "tcp":
        net = "raw"
    flow = get("flow", "")
    encryption = get("encryption", "none") or "none"
    ob = {"protocol": "vless", "settings": {"vnext": [{"address": p.hostname, "port": p.port, "users": [{"id": p.username, "encryption": encryption, "flow": flow}]}]}, "streamSettings": {"network": net, "security": security}}
    ss = ob["streamSettings"]
    if net == "ws":
        ss["wsSettings"] = {"path": get("path", "/") or "/", "headers": {}}
        h = get("host", "")
        if h:
            ss["wsSettings"]["headers"]["Host"] = h
    elif net == "grpc":
        ss["grpcSettings"] = {"serviceName": get("serviceName", "") or get("path", "")}
    elif net in ("xhttp", "splithttp"):
        ss["xhttpSettings"] = {"path": get("path", "/") or "/", "host": get("host", "")}
        ss["network"] = "xhttp"
    if security == "tls":
        tls = {}
        sni = get("sni", "") or get("host", "") or p.hostname
        if sni:
            tls["serverName"] = sni
        fp = get("fp", "")
        if fp:
            tls["fingerprint"] = fp
        alpn = get("alpn", "")
        if alpn:
            tls["alpn"] = alpn.split(",")
        ss["tlsSettings"] = tls
    elif security == "reality":
        reality = {"fingerprint": get("fp", "chrome") or "chrome", "show": False}
        sni = get("sni", "") or p.hostname
        if sni:
            reality["serverName"] = sni
        pbk = get("pbk", "")
        if pbk:
            reality["publicKey"] = pbk
        sid = get("sid", "")
        if sid:
            reality["shortId"] = sid
        spx = get("spx", "")
        if spx:
            reality["spiderX"] = spx
        ss["realitySettings"] = reality
    return ob


def parse_vmess(uri):
    body = uri[len("vmess://"):]
    try:
        dec = base64.b64decode(body + "==").decode("utf-8")
    except Exception:
        dec = body
    try:
        obj = json.loads(dec)
    except Exception:
        return None
    host = obj.get("add")
    port = int(obj.get("port", 0))
    uid = obj.get("id")
    if not host or not port or not uid:
        return None
    aid = int(obj.get("aid", 0) or 0)
    scy = obj.get("scy") or obj.get("cipher") or "auto"
    net = obj.get("net") or "tcp"
    tls = obj.get("tls") or "none"
    ob = {"protocol": "vmess", "settings": {"servers": [{"address": host, "port": port, "users": [{"id": uid, "alterId": aid, "security": scy}]}]}, "streamSettings": {"network": net, "security": tls}}
    ss = ob["streamSettings"]
    if net == "ws":
        ss["wsSettings"] = {"path": obj.get("path") or "/", "headers": {"Host": obj.get("host") or host}}
    elif net == "grpc":
        ss["grpcSettings"] = {"serviceName": obj.get("path") or obj.get("serviceName") or ""}
    if tls == "tls":
        tlsset = {}
        sni = obj.get("sni") or host
        if sni:
            tlsset["serverName"] = sni
        fp = obj.get("fp")
        if fp:
            tlsset["fingerprint"] = fp
        alpn = obj.get("alpn")
        if alpn:
            tlsset["alpn"] = alpn.split(",") if isinstance(alpn, str) else alpn
        ss["tlsSettings"] = tlsset
    return ob


def parse_trojan(uri):
    p = urllib.parse.urlsplit(uri)
    if not p.hostname or not p.port or not p.username:
        return None
    q = urllib.parse.parse_qs(p.query)
    def get(k, d=""):
        return q.get(k, [d])[0]
    net = get("type", "tcp") or "tcp"
    security = get("security", "tls") or "tls"
    ob = {"protocol": "trojan", "settings": {"servers": [{"address": p.hostname, "port": p.port, "password": p.username}]}, "streamSettings": {"network": net, "security": security}}
    ss = ob["streamSettings"]
    if net == "ws":
        ss["wsSettings"] = {"path": get("path", "/") or "/", "headers": {}}
        h = get("host", "") or p.hostname
        if h:
            ss["wsSettings"]["headers"]["Host"] = h
    elif net == "grpc":
        ss["grpcSettings"] = {"serviceName": get("serviceName", "") or get("path", "")}
    if security == "tls":
        tls = {}
        sni = get("sni", "") or p.hostname
        if sni:
            tls["serverName"] = sni
        fp = get("fp", "")
        if fp:
            tls["fingerprint"] = fp
        alpn = get("alpn", "")
        if alpn:
            tls["alpn"] = alpn.split(",")
        ss["tlsSettings"] = tls
    return ob


def parse_uri(uri):
    uri = uri.strip()
    if "://" not in uri:
        return None
    scheme = uri.split("://", 1)[0].lower()
    try:
        if scheme == "ss":
            return parse_ss(uri)
        if scheme == "vless":
            return parse_vless(uri)
        if scheme == "vmess":
            return parse_vmess(uri)
        if scheme == "trojan":
            return parse_trojan(uri)
    except Exception:
        return None
    return None


def host_port_of(uri):
    ob = parse_uri(uri)
    if not ob:
        return None
    st = ob.get("settings", {})
    if "vnext" in st:
        v = st["vnext"][0]
        return v.get("address"), v.get("port")
    if "servers" in st:
        sv = st["servers"][0]
        return sv.get("address"), sv.get("port")
    return None


def test_one(uri):
    outbound = parse_uri(uri)
    if not outbound:
        return None
    outbound["tag"] = "proxy"
    cfg = {
        "log": {"loglevel": "none"},
        "inbounds": [{"tag": "http-in", "listen": "127.0.0.1", "port": TEST_PORT, "protocol": "http", "settings": {"allowTransparent": False}}],
        "outbounds": [outbound],
        "routing": {"rules": [{"type": "field", "inboundTag": ["http-in"], "outboundTag": "proxy"}]},
    }
    cfg_path = "/tmp/_test_xray.json"
    with open(cfg_path, "w") as f:
        json.dump(cfg, f)
    # kill old test xray
    subprocess.run(["pkill", "-f", "_test_xray.json"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.3)
    try:
        tr = subprocess.run([XRAY, "run", "-test", "-c", cfg_path], capture_output=True, text=True, timeout=15)
        log("TEST rc=%s" % tr.returncode)
        log("TEST stdout: %s" % tr.stdout.strip()[:500])
        log("TEST stderr: %s" % tr.stderr.strip()[:500])
    except Exception as e:
        log("TEST exc: %s" % e)
    try:
        f_out = open("/tmp/_test_xray.log", "w")
        f_err = open("/tmp/_test_xray.err", "w")
        proc = subprocess.Popen([XRAY, "run", "-c", cfg_path], stdout=f_out, stderr=f_err)
    except Exception as e:
        log("start xray failed: %s" % e)
        return None
    ready = False
    for _ in range(30):
        if proc.poll() is not None:
            log("xray exited rc=%s" % proc.returncode)
            break
        try:
            s = socket.create_connection(("127.0.0.1", TEST_PORT), timeout=0.5)
            s.close()
            ready = True
            break
        except Exception:
            time.sleep(0.25)
    if not ready:
        try:
            err=open("/tmp/_test_xray.err").read().strip()
            log("errfile: %s" % err[:300])
        except Exception as e:
            log("noerrfile: %s" % e)
        try:
            out=open("/tmp/_test_xray.log").read().strip()
            log("logfile: %s" % out[:300])
        except Exception as e:
            log("nologfile: %s" % e)
    log("ready=%s" % ready)
    if not ready:
        try:
            err=open("/tmp/_test_xray.err").read().strip()
            if err:
                log("xray err: " + err[:300])
        except Exception:
            pass
    latency = None
    if ready:
        try:
            r = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code} %{time_total}", "-x", "http://127.0.0.1:%d" % TEST_PORT, "https://www.google.com/generate_204"], capture_output=True, text=True, timeout=10)
            parts = r.stdout.strip().split()
            if not (len(parts) == 2 and parts[0] == "204"):
                log("curl: %s" % r.stdout.strip()[:80])
            if len(parts) == 2 and parts[0] == "204":
                latency = float(parts[1])
        except Exception:
            pass
    try:
        proc.terminate()
        proc.wait(timeout=5)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
    subprocess.run(["pkill", "-f", "_test_xray.json"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for fp in (cfg_path, "/tmp/_test_xray.log", "/tmp/_test_xray.err"):
        try:
            os.remove(fp)
        except Exception:
            pass
    return latency


def main():
    uris = set()
    for url in SOURCES:
        text = fetch_text(url)
        if not text:
            continue
        text = maybe_b64(text)
        for line in text.splitlines():
            line = line.strip()
            if "://" in line:
                uris.add(line)
    log("collected %d unique URIs" % len(uris))
    # reachability prefilter
    filtered = []
    for u in uris:
        hp = host_port_of(u)
        if hp and hp[0] and hp[1]:
            try:
                s = socket.create_connection((hp[0], int(hp[1])), timeout=3)
                s.close()
                filtered.append(u)
            except Exception:
                continue
        else:
            filtered.append(u)
    log("after tcp prefilter: %d" % len(filtered))
    # test
    healthy = []
    tested = 0
    for u in filtered:
        if tested >= MAX_TEST:
            break
        if len(healthy) >= TARGET + 5:
            # early stop if enough
            break
        tested += 1
        lat = test_one(u)
        if lat is not None:
            healthy.append((u, lat))
            log("healthy %s -> %.2f" % (u[:50], lat))
    healthy.sort(key=lambda x: x[1])
    chosen = [u for u, _ in healthy[:TARGET]]
    out = {
        "updated": datetime.now(timezone.utc).isoformat(),
        "count": len(chosen),
        "servers": chosen,
    }
    with open("latest.json", "w") as f:
        json.dump(out, f, indent=2)
    log("wrote latest.json with %d servers" % len(chosen))


if __name__ == "__main__":
    main()
