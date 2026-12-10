#!/usr/bin/env python3
"""
Alita Systems · DefeQov Panel v5 — як файл (single file)
PythonAnywhere-style: Dashboard · Consoles · Files · Web apps · Tasks · Network · Account · Help.
Теми: light / dark.  Забонҳо: English / Русский / Тоҷикӣ.

Насби пурраи автоматӣ дар VPS (бо root, як фармон):
    python3 panel.py install
(venv, Caddy, HTTPS, systemd, домени автоматӣ ва порт — ҳамааш худкор.)

Дастӣ:
    python3 -m venv ~/panel-venv && source ~/panel-venv/bin/activate
    pip install fastapi uvicorn psutil websockets
    python panel.py setup      # парол (як маротиба)
    python panel.py            # 127.0.0.1:8080
Тағйири host/port:  PANEL_HOST=0.0.0.0 PANEL_PORT=8765 python panel.py
"""
import asyncio, base64, contextvars, fcntl, getpass, hashlib, hmac, json, os, pty, re, secrets
import copy, gzip, platform, shutil, signal, socket, struct, subprocess, sys, termios, threading, time
import urllib.error, urllib.request, zipfile
from pathlib import Path

CONF_DIR = Path(os.environ.get("PANEL_DIR", Path.home() / ".panel"))
CONF_FILE = CONF_DIR / "config.json"
LOG_DIR = CONF_DIR / "logs"
PID_FILE = CONF_DIR / "pids.json"
ROOT = Path(os.environ.get("PANEL_ROOT", Path.home())).resolve()
NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
LOCK = threading.Lock()
CFG_LOCK = threading.RLock()
PROC_KINDS = ("wsgi", "asgi", "custom")
SITES_DIR = Path(os.environ.get("PANEL_CADDY_SITES", "/etc/caddy/sites.d"))
CADDYFILE = Path(os.environ.get("PANEL_CADDYFILE", "/etc/caddy/Caddyfile"))
CADDY_ADMIN = os.environ.get("PANEL_CADDY_ADMIN", "http://127.0.0.1:2019")
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,63}$")
MODULE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*:[A-Za-z_][A-Za-z0-9_]*$")
PATH_RE = re.compile(r"^[A-Za-z0-9_./-]{1,200}$")
URL_RE = re.compile(r"^/?[A-Za-z0-9._~/-]{1,100}$")
USER_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")
ENV_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
VERSION = "5.2"
UI_MARK = "<!--UI:5.2-->"
MAX_CONSOLES = int(os.environ.get("PANEL_MAX_CONSOLES", "10"))


# ───────────────────────── конфиг ─────────────────────────
def hash_pw(pw: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 200_000).hex()


def load_cfg() -> dict:
    return json.loads(CONF_FILE.read_text())


def save_cfg(c: dict):
    with LOCK:
        CONF_DIR.mkdir(parents=True, exist_ok=True)
        tmp = CONF_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(c, indent=2, ensure_ascii=False))
        os.chmod(tmp, 0o600)
        tmp.replace(CONF_FILE)


def mutate(fn):
    """Тағйири атомарии конфиг (бо қулф)."""
    with CFG_LOCK:
        c = load_cfg()
        fn(c)
        save_cfg(c)
        return c


def setup():
    CONF_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(CONF_DIR, 0o700)
    LOG_DIR.mkdir(exist_ok=True)
    pw = getpass.getpass("New password (min 10 characters): ")
    if len(pw) < 10 or pw != getpass.getpass("Repeat: "):
        sys.exit("Password too short (min 10) or does not match.")
    cfg = load_cfg() if CONF_FILE.exists() else {"bots": []}
    salt = secrets.token_bytes(16)
    cfg.update(salt=salt.hex(), hash=hash_pw(pw, salt))
    cfg.setdefault("secret", secrets.token_hex(32))
    save_cfg(cfg)
    print("Done. Now run: python panel.py")


# ───────────────────────── аутентификатсия ─────────────────────────
TOKEN_TTL = 12 * 3600
fails: dict = {}  # ip -> (шумора, то кай баста)


def make_tok() -> str:
    exp = str(int(time.time()) + TOKEN_TTL)
    sig = hmac.new(load_cfg()["secret"].encode(), exp.encode(), "sha256").hexdigest()
    return f"{exp}.{sig}"


def check_tok(tok) -> bool:
    try:
        exp, sig = tok.split(".")
        good = hmac.new(load_cfg()["secret"].encode(), exp.encode(), "sha256").hexdigest()
        return hmac.compare_digest(sig, good) and int(exp) > time.time()
    except Exception:
        return False


# ───────────────────────── роҳи бехатар ─────────────────────────
ACTOR_CV = contextvars.ContextVar("actor", default="panel")


def safe(p: str = "") -> Path:
    from fastapi import HTTPException
    full = (ROOT / str(p).lstrip("/")).resolve()
    if full != ROOT and ROOT not in full.parents:
        raise HTTPException(403, "e:outside")
    if ACTOR_CV.get().startswith("ai:"):
        # токени AI ба сирри панел (config, токенҳо, калидҳои SSH) даст намерасонад
        for secret_dir in drive_secret_dirs():
            if full == secret_dir or secret_dir in full.parents:
                raise HTTPException(403, "e:outside")
    return full


# ───────────────────────── идоракунии ботҳо ─────────────────────────
procs: dict = {}


def load_pids() -> dict:
    try:
        return json.loads(PID_FILE.read_text())
    except Exception:
        return {}


def save_pids(d: dict):
    PID_FILE.write_text(json.dumps(d))


def is_alive(name: str) -> bool:
    import psutil
    p = procs.get(name)
    if p is not None:
        if p.poll() is None:
            return True
        procs.pop(name, None)
        return False
    pid = load_pids().get(name)
    if not pid:
        return False
    try:
        return psutil.Process(pid).status() != psutil.STATUS_ZOMBIE
    except Exception:
        return False


def bot_start(b: dict):
    if is_alive(b["name"]):
        return
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    log = open(LOG_DIR / f"{b['name']}.log", "ab")
    log.write(f"\n--- start {time.strftime('%F %T')} ---\n".encode())
    log.flush()
    p = subprocess.Popen(
        b["cmd"], shell=True, cwd=b["cwd"], stdout=log, stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL, start_new_session=True,
        env=dict(os.environ, **b.get("env", {})))
    log.close()
    procs[b["name"]] = p
    d = load_pids()
    d[b["name"]] = p.pid
    save_pids(d)


def bot_stop(name: str):
    d = load_pids()
    pid = procs[name].pid if name in procs else d.get(name)
    if pid and is_alive(name):
        try:
            os.killpg(pid, signal.SIGTERM)
            for _ in range(50):
                time.sleep(0.1)
                if not is_alive(name):
                    break
            else:
                os.killpg(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    procs.pop(name, None)
    d.pop(name, None)
    save_pids(d)


def find_bot(name: str) -> dict:
    from fastapi import HTTPException
    for b in load_cfg()["bots"]:
        if b["name"] == name:
            return b
    raise HTTPException(404, "e:no_bot")


# ───────────────────────── Web apps (Caddy) ─────────────────────────
def cq(s) -> str:
    return '"' + str(s).replace("\\", "\\\\").replace('"', '\\"') + '"'


def port_open(p) -> bool:
    try:
        with socket.socket() as so:
            so.settimeout(0.3)
            return so.connect_ex(("127.0.0.1", int(p))) == 0
    except Exception:
        return False


def free_port(used) -> int:
    for p in range(9101, 9400):
        if p not in used and not port_open(p):
            return p
    raise RuntimeError("no free port")


def web_cmd(w: dict) -> str:
    if w["kind"] == "custom":
        return w["cmd"].replace("{port}", str(w["port"]))
    venv = w.get("venv") or ""
    base = ROOT / venv if venv else ROOT / w.get("src", "") / "venv"

    def tool(t):
        pth = base / "bin" / t
        return str(pth) if pth.exists() else t

    if w["kind"] == "wsgi":
        if w.get("name") == "Chinema":
            return f"{tool('gunicorn')} --workers 2 --threads 8 --worker-class gthread --timeout 60 -b 127.0.0.1:{w['port']} {w['module']}"
        return f"{tool('gunicorn')} -w 2 -b 127.0.0.1:{w['port']} {w['module']}"
    return f"{tool('uvicorn')} {w['module']} --host 127.0.0.1 --port {w['port']}"


def web_proc(w: dict) -> dict:
    return {"name": "web_" + w["name"], "cwd": str(ROOT / w.get("src", "")),
            "cmd": web_cmd(w), "env": {**w.get("env", {}), "PORT": str(w["port"])}}


def gen_site(w: dict) -> str:
    out = [f"{w['domain']} {{"]
    if w.get("auth"):
        out += ["    basic_auth {", f"        {w['auth']['user']} {w['auth']['hash']}", "    }"]
    ex = (w.get("extra_caddy") or "").strip("\n")
    if ex:
        out += ["    " + ln for ln in ex.splitlines()]
    for s in w.get("statics", []):
        out += [f"    handle_path {s['url']}/* {{",
                f"        root * {cq(ROOT / s['dir'])}", "        file_server", "    }"]
    out.append("    handle {")
    if w["kind"] == "static":
        out += [f"        root * {cq(ROOT / w['src'])}", "        file_server"]
    else:
        out.append(f"        reverse_proxy 127.0.0.1:{w['port']}")
    out += ["    }", "}"]
    return "\n".join(out) + "\n"


def caddy_reload():
    """Caddyfile-ро ба admin API-и Caddy мефиристад (бе root). Хатогӣ → матн."""
    try:
        body = CADDYFILE.read_text().encode()
        req = urllib.request.Request(CADDY_ADMIN + "/load", data=body, method="POST",
                                     headers={"Content-Type": "text/caddyfile"})
        urllib.request.urlopen(req, timeout=30).read()
        return None
    except urllib.error.HTTPError as e:
        return "e:caddy|" + e.read().decode("utf-8", "replace")[:600]
    except Exception as e:
        return f"e:caddy_unreach|{e}"


def sync_sites(cfg=None, previous_cfg=None):
    """Only update Caddy files for web apps changed by this panel operation."""
    cfg = cfg if cfg is not None else load_cfg()
    previous_cfg = previous_cfg if previous_cfg is not None else cfg

    before = {w["name"]: w for w in previous_cfg.get("webs", [])}
    after = {w["name"]: w for w in cfg.get("webs", [])}
    changed = {
        name for name in (set(before) | set(after))
        if before.get(name) != after.get(name)
    }

    # Never scan/rewrite/delete unrelated site files. Only touch names whose
    # web-app records changed in this transaction.
    previous_files = {}
    targets = {}
    try:
        for name in changed:
            path = SITES_DIR / f"{name}.caddy"
            previous_files[name] = path.read_text() if path.is_file() else None
            web = after.get(name)
            if web is None or not web.get("enabled", True):
                targets[name] = None
            else:
                targets[name] = gen_site(web)

        for name, content in targets.items():
            path = SITES_DIR / f"{name}.caddy"
            if content is None:
                if path.exists():
                    path.unlink()
            elif previous_files[name] != content:
                path.write_text(content)
    except OSError as e:
        # Restore only files belonging to this transaction.
        for name, content in previous_files.items():
            path = SITES_DIR / f"{name}.caddy"
            try:
                if content is None:
                    path.unlink(missing_ok=True)
                else:
                    path.write_text(content)
            except OSError:
                pass
        return f"e:sites_dir|{SITES_DIR}: {e.strerror}"

    err = caddy_reload()
    if err:
        for name, content in previous_files.items():
            path = SITES_DIR / f"{name}.caddy"
            try:
                if content is None:
                    path.unlink(missing_ok=True)
                else:
                    path.write_text(content)
            except OSError:
                pass
        caddy_reload()
    return err


def caddy_status() -> dict:
    s = {"sites_dir": SITES_DIR.is_dir() and os.access(SITES_DIR, os.W_OK)}
    try:
        txt = CADDYFILE.read_text()
    except OSError:
        txt = ""
    s["import"] = str(SITES_DIR) in txt
    try:
        urllib.request.urlopen(CADDY_ADMIN + "/config/", timeout=3).read()
        s["admin"] = True
    except Exception:
        s["admin"] = False
    try:
        s["home"] = bool(ROOT.stat().st_mode & 0o001)
    except OSError:
        s["home"] = False
    s["ok"] = all(s.values())
    return s


def caddy_setup():
    """Як фармон (root): Caddy-ро ба панел пайваст мекунад (sites.d, import, ProtectHome)."""
    import grp, pwd
    if os.geteuid() != 0:
        sys.exit("Run as root (over SSH as root).")
    owner = pwd.getpwuid(os.stat(os.path.abspath(__file__)).st_uid)
    SITES_DIR.mkdir(parents=True, exist_ok=True)
    try:
        grp.getgrnam("caddy")
        shutil.chown(SITES_DIR, owner.pw_name, "caddy")
    except KeyError:
        shutil.chown(SITES_DIR, owner.pw_name)
    os.chmod(SITES_DIR, 0o775)
    txt = CADDYFILE.read_text() if CADDYFILE.exists() else ""
    if str(SITES_DIR) not in txt:
        CADDYFILE.write_text(txt.rstrip("\n") + f"\nimport {SITES_DIR}/*.caddy\n")
    home = Path(owner.pw_dir)
    os.chmod(home, os.stat(home).st_mode | 0o001)
    d = Path(os.environ.get("PANEL_SYSTEMD_DIR", "/etc/systemd/system")) / "caddy.service.d"
    d.mkdir(parents=True, exist_ok=True)
    (d / "home.conf").write_text("[Service]\nProtectHome=read-only\n")
    if not os.environ.get("PANEL_NO_SYSTEMCTL"):
        subprocess.run(["systemctl", "daemon-reload"], check=False)
        subprocess.run(["systemctl", "restart", "caddy"], check=False)
    print(f"OK: Caddy is connected to the panel (user: {owner.pw_name}). Reload the Web page.")


# ───────────────────────── IP / домени автоматӣ / build ─────────────────────────
_IP_FAIL = 0.0
_DNS: dict = {}
BUILDING: set = set()


def public_ip() -> str:
    """IP-и ҷамъиятии сервер (кэш дар config). Холӣ — агар муайян нашавад."""
    global _IP_FAIL
    v = os.environ.get("PANEL_PUBLIC_IP", "").strip()
    if v:
        return v
    try:
        v = load_cfg().get("public_ip", "")
    except Exception:
        v = ""
    if v:
        return v
    if time.time() - _IP_FAIL < 60:
        return ""
    for u in ("https://api.ipify.org", "https://ifconfig.me/ip", "https://icanhazip.com"):
        try:
            req = urllib.request.Request(u, headers={"User-Agent": "curl/8"})
            v = urllib.request.urlopen(req, timeout=4).read().decode().strip()
        except Exception:
            continue
        if IP_RE.match(v) and all(int(x) < 256 for x in v.split(".")):
            mutate(lambda c, v=v: c.update(public_ip=v))
            return v
    _IP_FAIL = time.time()
    return ""


def ip_reset():
    global _IP_FAIL
    _IP_FAIL = 0.0
    mutate(lambda c: c.pop("public_ip", None))


def auto_base() -> str:
    """Домени ройгони автоматӣ: <IP бо тире>.sslip.io (DNS-и wildcard, бе харидани домен)."""
    ip = public_ip()
    return ip.replace(".", "-") + ".sslip.io" if ip else ""


def base_domain() -> str:
    b = (load_cfg().get("base_domain") or "").strip().lower()
    return b if DOMAIN_RE.match(b) else auto_base()


def panel_url() -> str:
    try:
        return "https://" + (SITES_DIR / "_panel.caddy").read_text().split()[0]
    except Exception:
        return ""


def dns_state(dom: str) -> str:
    """ok | none | unknown | mismatch:<ip,...> (кэш 60 сония)."""
    now = time.time()
    c = _DNS.get(dom)
    if c and now - c[0] < 60:
        return c[1]
    try:
        ips = {a[4][0] for a in socket.getaddrinfo(dom, None, socket.AF_INET)}
        ip = public_ip()
        st = "unknown" if not ip else ("ok" if ip in ips else "mismatch:" + ",".join(sorted(ips))[:60])
    except OSError:
        st = "none"
    _DNS[dom] = (now, st)
    return st


def venv_dir(w: dict) -> Path:
    v = (w.get("venv") or "").strip("/")
    return ROOT / v if v else ROOT / w.get("src", "") / "venv"


def tool_missing(w: dict) -> bool:
    t = "gunicorn" if w["kind"] == "wsgi" else "uvicorn"
    return not (venv_dir(w) / "bin" / t).exists() and not shutil.which(t)


def _build(name: str):
    ok = False
    try:
        w = next((x for x in load_cfg().get("webs", []) if x["name"] == name), None)
        if not w:
            return
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        src_dir, vd = ROOT / w.get("src", ""), venv_dir(w)
        with open(LOG_DIR / f"web_{name}.log", "ab") as log:
            def run(cmd):
                log.write(("\n$ " + " ".join(map(str, cmd)) + "\n").encode())
                log.flush()
                return subprocess.run(cmd, cwd=src_dir, stdout=log, stderr=subprocess.STDOUT,
                                      stdin=subprocess.DEVNULL).returncode

            log.write(f"\n--- build {time.strftime('%F %T')} ---\n".encode())
            ok = True
            if not (vd / "bin" / "python").exists():
                ok = run([sys.executable, "-m", "venv", str(vd)]) == 0
            py = str(vd / "bin" / "python")
            req = src_dir / "requirements.txt"
            if ok and req.is_file():
                ok = run([py, "-m", "pip", "install", "-r", str(req)]) == 0
            if ok and w["kind"] in ("wsgi", "asgi"):
                ok = run([py, "-m", "pip", "install", "gunicorn" if w["kind"] == "wsgi" else "uvicorn"]) == 0
            log.write(f"--- build {'finished OK' if ok else 'FAILED'} ---\n".encode())
        if ok and w.get("enabled", True) and w["kind"] in PROC_KINDS:
            bot_stop("web_" + name)
            bot_start(web_proc(w))
    except Exception as e:
        print("build:", e, file=sys.stderr, flush=True)
    finally:
        BUILDING.discard(name)


def start_build(name: str) -> bool:
    with LOCK:
        if name in BUILDING:
            return False
        BUILDING.add(name)
    threading.Thread(target=_build, args=(name,), daemon=True).start()
    return True


# ───────────────────────── назораткунанда (always-on) ─────────────────────────
def supervisor():
    """Ҳар 10 сония: вазифаҳои «auto» ва web appҳоро, агар афтода бошанд, дубора оғоз мекунад."""
    hist: dict = {}
    time.sleep(3)
    while True:
        try:
            cfg = load_cfg()
            items = [(b["name"], b) for b in cfg.get("bots", []) if b.get("auto") and b.get("run", True)]
            for w in cfg.get("webs", []):
                if w.get("enabled", True) and w["kind"] in PROC_KINDS:
                    items.append(("web_" + w["name"], web_proc(w)))
            for name, b in items:
                if is_alive(name) or name[4:] in BUILDING:
                    continue
                h = [t for t in hist.get(name, []) if time.time() - t < 300]
                if len(h) >= 5:  # зиёда аз 5 бор дар 5 дақиқа — истед
                    continue
                h.append(time.time())
                hist[name] = h
                bot_start(b)
        except Exception as e:
            print("supervisor:", e, file=sys.stderr, flush=True)
        time.sleep(10)


def install():
    """Насби пурра дар VPS (root): venv, пакетҳо, Caddy, HTTPS, systemd, домени автоматӣ."""
    if os.geteuid() != 0:
        sys.exit("Run as root:  sudo python3 panel.py install")
    script = os.path.abspath(__file__)
    venv = CONF_DIR / "venv"
    apt = shutil.which("apt-get")

    def sh(cmd, check=True):
        print("\n$", cmd if isinstance(cmd, str) else " ".join(cmd), flush=True)
        r = subprocess.run(cmd, shell=isinstance(cmd, str))
        if check and r.returncode:
            sys.exit(f"Failed (exit {r.returncode}). Fix the error above and run install again.")

    CONF_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(CONF_DIR, 0o700)
    if apt:
        sh("DEBIAN_FRONTEND=noninteractive apt-get update -y && DEBIAN_FRONTEND=noninteractive apt-get install -y "
           "python3-venv python3-pip curl gnupg apt-transport-https ca-certificates", check=False)
    if not (venv / "bin" / "python").exists():
        sh([sys.executable, "-m", "venv", str(venv)])
    sh([str(venv / "bin" / "python"), "-m", "pip", "install", "fastapi", "uvicorn[standard]", "psutil", "websockets"])
    if not shutil.which("caddy"):
        if not apt:
            sys.exit("Caddy is not installed. Install it (https://caddyserver.com/docs/install) and run install again.")
        sh("curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor --yes "
           "-o /usr/share/keyrings/caddy-stable-archive-keyring.gpg && "
           "curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' "
           "> /etc/apt/sources.list.d/caddy-stable.list && "
           "DEBIAN_FRONTEND=noninteractive apt-get update -y && DEBIAN_FRONTEND=noninteractive apt-get install -y caddy",
           check=False)
        if not shutil.which("caddy"):
            sys.exit("Caddy installation failed. Install it manually and run install again.")
    if not CONF_FILE.exists():
        setup()
    caddy_setup()
    unit = f"""[Unit]
Description=DefeQov Panel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=HOME={Path.home()}
Environment=PANEL_DIR={CONF_DIR}
Environment=PANEL_ROOT={ROOT}
Environment=PANEL_HOST=127.0.0.1
Environment=PANEL_PORT={os.environ.get("PANEL_PORT", "8080")}
WorkingDirectory={ROOT}
ExecStart={venv}/bin/python {script}
Restart=always
RestartSec=3
KillMode=process

[Install]
WantedBy=multi-user.target
"""
    Path("/etc/systemd/system/defeqov-panel.service").write_text(unit)
    sh("systemctl daemon-reload && systemctl enable defeqov-panel && systemctl restart defeqov-panel")
    base = base_domain()
    url = ""
    if base:
        dom = "panel." + base
        (SITES_DIR / "_panel.caddy").write_text(
            f"{dom} {{\n    reverse_proxy 127.0.0.1:{os.environ.get('PANEL_PORT', '8080')}\n}}\n")
        err = caddy_reload()
        url = f"https://{dom}" if not err else ""
        if err:
            print("Caddy:", err)
    if shutil.which("ufw"):
        st = subprocess.run(["ufw", "status"], capture_output=True, text=True).stdout
        if "inactive" not in st.lower():
            sh("ufw allow 80/tcp && ufw allow 443/tcp", check=False)
    print("\n" + "=" * 60)
    print("DefeQov Panel is installed and running (starts on boot).")
    print("Panel URL :", url or f"http://127.0.0.1:{os.environ.get('PANEL_PORT', '8080')} (SSH tunnel)")
    print("Open ports 80 and 443 in your VPS provider's firewall if the page does not open.")
    print("=" * 60)


# ───────────────────────── консолҳо (PTY, давомнок) ─────────────────────────
CONSOLES: dict = {}
CON_LOCK = threading.Lock()


class Console:
    """Сессияи PTY-и воқеӣ. Бо қатъ шудани WebSocket намемирад; бо «Close» қатъ мешавад."""

    def __init__(self, cid: str, kind: str, cwd: Path):
        self.id, self.kind, self.cwd = cid, kind, cwd
        self.cwd_rel = "" if cwd == ROOT else str(cwd.relative_to(ROOT))
        self.created, self.ended = time.time(), 0.0
        self.alive, self.buf, self.subs = True, bytearray(), []
        self.lock = threading.Lock()
        self.rec = None
        shell = os.environ.get("SHELL") or "/bin/bash"
        argv = ["python3", "-q"] if kind == "python" else [shell, "-l"]
        pid, fd = pty.fork()
        if pid == 0:
            try:
                os.chdir(cwd)
                os.execvpe(argv[0], argv, dict(os.environ, TERM="xterm-256color", LANG="C.UTF-8"))
            finally:
                os._exit(1)
        self.pid, self.fd = pid, fd
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self):
        import select
        reaped = False
        while True:
            try:
                r, _, _ = select.select([self.fd], [], [], 1.0)
            except (OSError, ValueError):
                break
            if r:
                try:
                    data = os.read(self.fd, 65536)
                except OSError:
                    data = b""
                if not data:
                    break
                if self.rec:
                    self.rec.feed_out(data)
                with self.lock:
                    self.buf += data
                    if len(self.buf) > 262144:
                        del self.buf[:len(self.buf) - 262144]
                    subs = list(self.subs)
                for loop, q in subs:
                    try:
                        loop.call_soon_threadsafe(q.put_nowait, data)
                    except RuntimeError:
                        pass
            else:
                try:
                    if os.waitpid(self.pid, os.WNOHANG)[0]:
                        reaped = True
                        break
                except ChildProcessError:
                    reaped = True
                    break
        if not reaped:
            for _ in range(30):
                try:
                    if os.waitpid(self.pid, os.WNOHANG)[0]:
                        break
                except ChildProcessError:
                    break
                time.sleep(0.1)
            else:
                try:
                    os.killpg(self.pid, signal.SIGKILL)
                    os.waitpid(self.pid, 0)
                except Exception:
                    pass
        with self.lock:
            self.alive, self.ended = False, time.time()
            subs = list(self.subs)
        try:
            os.close(self.fd)
        except OSError:
            pass
        for loop, q in subs:
            try:
                loop.call_soon_threadsafe(q.put_nowait, b"")
            except RuntimeError:
                pass

    def attach(self, loop, q):
        with self.lock:
            snap = bytes(self.buf)
            if self.alive:
                self.subs.append((loop, q))
            return snap, self.alive

    def detach(self, q):
        with self.lock:
            self.subs = [s for s in self.subs if s[1] is not q]

    def write(self, data: bytes):
        if self.alive:
            if self.rec:
                self.rec.feed_in(data)
            try:
                os.write(self.fd, data)
            except OSError:
                pass

    def resize(self, cols: int, rows: int):
        if self.alive:
            cols, rows = max(2, min(cols, 500)), max(2, min(rows, 300))
            try:
                fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
            except OSError:
                pass

    def kill(self):
        if not self.alive:
            return
        try:
            os.killpg(self.pid, signal.SIGHUP)
        except (ProcessLookupError, PermissionError):
            pass

        def force():
            time.sleep(2)
            if self.alive:
                try:
                    os.killpg(self.pid, signal.SIGKILL)
                except Exception:
                    pass

        threading.Thread(target=force, daemon=True).start()

    def info(self) -> dict:
        d = {"id": self.id, "kind": self.kind, "cwd": self.cwd_rel, "alive": self.alive,
             "created": int(self.created), "pid": self.pid, "rss": 0, "procs": 0, "cmd": "", "rec": self.rec is not None}
        if self.alive:
            try:
                import psutil
                p = psutil.Process(self.pid)
                ps = [p] + p.children(recursive=True)
                for x in ps:
                    try:
                        d["rss"] += x.memory_info().rss
                        d["procs"] += 1
                    except Exception:
                        pass
                d["cmd"] = ps[-1].name()
            except Exception:
                pass
        return d


# ───────────────────────── v5: ёвариҳо (бидуни FastAPI) ─────────────────────────
import ipaddress, tarfile

AUDIT_FILE = CONF_DIR / "audit.jsonl"
REC_DIR = CONF_DIR / "rec"
BACKUP_DIR = CONF_DIR / "backups"
AUDIT_LOCK = threading.Lock()
LOG_MAX = int(float(os.environ.get("PANEL_LOG_MAX_MB", "20")) * 1048576)
NO_EXEC = os.environ.get("PANEL_NO_EXEC", "") == "1"
SVC_RE = re.compile(r"^[A-Za-z0-9@_.:-]{1,64}$")
CID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
DEFAULT_SERVICES = ["caddy", "defeqov-panel", "postgresql", "mysql", "mariadb", "redis-server",
                    "docker", "nginx", "ssh", "fail2ban", "ufw", "cron"]
SSH_KEY_RE = re.compile(
    r"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|"
    r"sk-ecdsa-sha2-nistp256@openssh\.com) ([A-Za-z0-9+/=]{20,}) ?([^\r\n]{0,100})$")
CRON_MACROS = ("@reboot", "@hourly", "@daily", "@weekly", "@monthly", "@yearly", "@annually", "@midnight")
CRON_FIELD_RE = re.compile(r"^[0-9*/,\-A-Za-z?]{1,60}$")
TOTP_STEP = 30


# ── иҷрои фармонҳо (рӯйхат, бе shell)
def run(cmd: list, timeout: int = 20, input: str = None, cwd=None, env=None):
    """(rc, out, err). rc=127 агар барнома набошад, 124 агар вақт гузашт."""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, input=input,
                           cwd=cwd, env=env, errors="replace")
        return r.returncode, r.stdout, r.stderr
    except FileNotFoundError:
        return 127, "", f"{cmd[0]}: not found"
    except subprocess.TimeoutExpired as e:
        out = e.stdout.decode("utf-8", "replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        return 124, out, "timeout"
    except Exception as e:  # pragma: no cover
        return 1, "", str(e)


_SUDO = {"ok": None, "t": 0.0}
PERM_HINTS = ("permission denied", "access denied", "authentication", "must be root", "not permitted",
              "operation not permitted", "interactive", "you need to be root", "got permission denied")


def sudo_ok() -> bool:
    if os.geteuid() == 0:
        return False  # лозим нест
    if _SUDO["ok"] is None or time.time() - _SUDO["t"] > 300:
        _SUDO["ok"] = bool(shutil.which("sudo")) and run(["sudo", "-n", "true"], 5)[0] == 0
        _SUDO["t"] = time.time()
    return _SUDO["ok"]


def run_priv(cmd: list, timeout: int = 20, input: str = None, prefer_sudo: bool = False, cwd=None):
    """Аввал бевосита; агар иҷозат набошад ва sudo -n кор кунад — бо sudo. (rc, out, err)."""
    if prefer_sudo and sudo_ok():
        return run(["sudo", "-n"] + cmd, timeout, input, cwd)
    rc, out, err = run(cmd, timeout, input, cwd)
    if rc not in (0, 127, 124) and any(h in (err + out).lower() for h in PERM_HINTS) and sudo_ok():
        return run(["sudo", "-n"] + cmd, timeout, input, cwd)
    return rc, out, err


def perm_err(err: str) -> bool:
    return any(h in (err or "").lower() for h in PERM_HINTS)


def short(s: str, n: int = 600) -> str:
    s = (s or "").strip()
    return s if len(s) <= n else s[:n] + "…"


# ── журнали амалҳо (audit)
def audit(actor: str, action: str, detail: str = "", ok: bool = True, ip: str = ""):
    rec = {"t": int(time.time()), "actor": actor, "action": action, "detail": short(detail, 400),
           "ok": bool(ok), "ip": ip}
    try:
        with AUDIT_LOCK:
            CONF_DIR.mkdir(parents=True, exist_ok=True)
            with open(AUDIT_FILE, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            try:
                if AUDIT_FILE.stat().st_size > 2_000_000:
                    lines = AUDIT_FILE.read_text("utf-8", "replace").splitlines()[-3000:]
                    AUDIT_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
            except OSError:
                pass
        try:
            os.chmod(AUDIT_FILE, 0o600)
        except OSError:
            pass
    except Exception:
        pass


def read_audit(limit: int = 200, q: str = "", actor: str = "") -> list:
    try:
        with AUDIT_LOCK:
            with open(AUDIT_FILE, "rb") as f:
                f.seek(0, 2)
                f.seek(max(0, f.tell() - 1_500_000))
                raw = f.read().decode("utf-8", "replace")
    except OSError:
        return []
    out = []
    q = q.lower().strip()
    for line in reversed(raw.splitlines()):
        try:
            r = json.loads(line)
        except Exception:
            continue
        if actor and not str(r.get("actor", "")).startswith(actor):
            continue
        if q and q not in (r.get("action", "") + " " + r.get("detail", "") + " " + r.get("actor", "")).lower():
            continue
        out.append(r)
        if len(out) >= limit:
            break
    return out


# ── TOTP (RFC 6238)
def totp_new() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _totp_at(secret: str, counter: int, digits: int = 6) -> str:
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    h = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    n = (struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(n).zfill(digits)


def totp_now(secret: str, t: float = None) -> str:
    return _totp_at(secret, int((time.time() if t is None else t) // TOTP_STEP))


def totp_check(secret: str, code: str, last: int = 0, window: int = 1, t: float = None):
    """→ counter-и дуруст ё None. Такрор (counter <= last) рад мешавад."""
    code = re.sub(r"\s+", "", code or "")
    if not re.fullmatch(r"\d{6}", code):
        return None
    base = int((time.time() if t is None else t) // TOTP_STEP)
    for d in range(-window, window + 1):
        c = base + d
        if c > last and hmac.compare_digest(_totp_at(secret, c), code):
            return c
    return None


def totp_uri(secret: str, account: str, issuer: str = "Alita Systems") -> str:
    from urllib.parse import quote
    return f"otpauth://totp/{quote(issuer)}:{quote(account)}?secret={secret}&issuer={quote(issuer)}&digits=6&period=30"


def rec_hash(code: str) -> str:
    return hashlib.sha256(code.strip().lower().encode()).hexdigest()


# ── cron
def cron_valid_schedule(s: str) -> bool:
    s = (s or "").strip()
    if s in CRON_MACROS:
        return True
    f = s.split()
    return len(f) == 5 and all(CRON_FIELD_RE.match(x) for x in f)


def parse_cron(text: str) -> list:
    items = []
    for raw in (text or "").splitlines():
        line = raw.rstrip()
        s = line.strip()
        if not s:
            items.append({"kind": "blank", "raw": ""})
            continue
        enabled = True
        body = s
        if s.startswith("#DISABLED# "):
            enabled, body = False, s[len("#DISABLED# "):].strip()
        elif s.startswith("#"):
            items.append({"kind": "comment", "raw": line})
            continue
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", body):
            items.append({"kind": "env", "raw": line})
            continue
        if body.startswith("@"):
            parts = body.split(None, 1)
            sched, cmd = parts[0], (parts[1] if len(parts) > 1 else "")
        else:
            parts = body.split(None, 5)
            if len(parts) < 6:
                items.append({"kind": "comment", "raw": line})
                continue
            sched, cmd = " ".join(parts[:5]), parts[5]
        if not cron_valid_schedule(sched) or not cmd.strip():
            items.append({"kind": "comment", "raw": line})
            continue
        items.append({"kind": "job", "enabled": enabled, "schedule": sched, "cmd": cmd})
    while items and items[-1]["kind"] == "blank":
        items.pop()
    return items


def build_cron(items: list) -> str:
    out = []
    for it in items:
        k = it.get("kind")
        if k == "blank":
            out.append("")
        elif k in ("comment", "env"):
            r = str(it.get("raw", ""))
            if "\n" in r or "\r" in r:
                raise ValueError("e:cron_bad")
            out.append(r)
        elif k == "job":
            sched, cmd = str(it.get("schedule", "")).strip(), str(it.get("cmd", "")).strip()
            if not cron_valid_schedule(sched):
                raise ValueError("e:cron_schedule")
            if not cmd or "\n" in cmd or "\r" in cmd or len(cmd) > 2000:
                raise ValueError("e:cron_cmd")
            out.append(("" if it.get("enabled", True) else "#DISABLED# ") + sched + " " + cmd)
        else:
            raise ValueError("e:cron_bad")
    return "\n".join(out).rstrip("\n") + "\n"


# ── UFW
UFW_RULE_RE = re.compile(r"^\[\s*(\d+)\]\s+(.+?)\s{2,}(ALLOW|DENY|REJECT|LIMIT)(?:\s+(IN|OUT|FWD))?\s+(.*)$")


def parse_ufw(text: str) -> dict:
    active = bool(re.search(r"^Status:\s*active", text or "", re.M | re.I))
    rules = []
    for line in (text or "").splitlines():
        m = UFW_RULE_RE.match(line.strip())
        if m:
            rules.append({"num": int(m.group(1)), "to": m.group(2).strip(), "action": m.group(3),
                          "dir": m.group(4) or "", "from": m.group(5).strip()})
    return {"active": active, "rules": rules}


def ufw_port_ok(p: str) -> bool:
    m = re.fullmatch(r"(\d{1,5})(?::(\d{1,5}))?", p or "")
    if not m:
        return False
    a, b = int(m.group(1)), int(m.group(2) or m.group(1))
    return 1 <= a <= 65535 and 1 <= b <= 65535 and a <= b


def ufw_cmd(action: str, port: str, proto: str, src: str) -> list:
    if action not in ("allow", "deny", "limit", "reject"):
        raise ValueError("e:ufw_bad")
    if not ufw_port_ok(port):
        raise ValueError("e:ufw_port")
    if proto not in ("tcp", "udp", "any"):
        raise ValueError("e:ufw_bad")
    src = (src or "").strip()
    if src:
        try:
            src = str(ipaddress.ip_network(src, strict=False))
        except ValueError:
            raise ValueError("e:ufw_ip")
    if src:
        cmd = ["ufw", action, "from", src, "to", "any", "port", port]
        if proto != "any":
            cmd += ["proto", proto]
        return cmd
    return ["ufw", action, port if proto == "any" else f"{port}/{proto}"]


# ── SSH калидҳо
def ssh_fp(blob: str) -> str:
    try:
        raw = base64.b64decode(blob + "=" * (-len(blob) % 4))
    except Exception:
        return ""
    return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")


def parse_ssh_keys(text: str) -> list:
    out = []
    for i, line in enumerate((text or "").splitlines()):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m = SSH_KEY_RE.match(s)
        if m:
            out.append({"type": m.group(1), "fp": ssh_fp(m.group(2)), "comment": m.group(3).strip(),
                        "blob": m.group(2), "line": i})
        else:
            out.append({"type": "other", "fp": "", "comment": s[:60] + ("…" if len(s) > 60 else ""),
                        "blob": "", "line": i})
    return out


# ── Caddy: директивҳои иловагӣ (бо санҷиши бехатарӣ)

def clean_extra_caddy(text: str) -> str:
    text = (text or "").replace("\r\n", "\n").strip("\n")
    if not text.strip():
        return ""
    if len(text) > 4000 or text.count("\n") > 100:
        raise ValueError("e:extra_long")
    depth = 0
    for ln in text.split("\n"):
        if len(ln) > 500:
            raise ValueError("e:extra_long")
        low = ln.strip().lower()
        if low.startswith(("import ", "import\t", "exec ")) or any(
                b in ln for b in ("{$", "{env.", "{file.", "<<", "`", "\x00")):
            raise ValueError("e:extra_bad")
        # шумориши ақолодҳо (беруни ададҳои ""‑рамзӣ)
        q = False
        prev = ""
        for ch in ln:
            if ch == '"' and prev != "\\":
                q = not q
            elif not q:
                if ch == "#":
                    break
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth < 0:
                        raise ValueError("e:extra_brace")
            prev = ch
    if depth != 0:
        raise ValueError("e:extra_brace")
    return text


# ── раванд / семплер (бе масдуд кардан)
SAMPLE = {"percpu": [], "cpu": 0.0, "inet": {"online": None, "ping": None, "host": ""}, "extra": {}, "extra_t": 0.0}
_sampler_on = [False]
PROC_CACHE: dict = {}


def _inet_check() -> dict:
    for host, port in (("1.1.1.1", 443), ("8.8.8.8", 53), ("9.9.9.9", 443)):
        t0 = time.time()
        try:
            socket.create_connection((host, port), timeout=1.5).close()
            return {"online": True, "ping": max(1, round((time.time() - t0) * 1000)), "host": host}
        except Exception:
            continue
    return {"online": False, "ping": None, "host": ""}


def sampler_loop():
    import psutil
    psutil.cpu_percent(interval=None, percpu=True)
    n = 0
    while True:
        try:
            pc = psutil.cpu_percent(interval=None, percpu=True) or [0.0]
            SAMPLE["percpu"] = pc[:64]
            SAMPLE["cpu"] = round(sum(pc) / len(pc), 1)
            if n % 8 == 0:
                SAMPLE["inet"] = _inet_check()
            n += 1
        except Exception:
            pass
        time.sleep(1.0)


def start_sampler():
    if not _sampler_on[0]:
        _sampler_on[0] = True
        threading.Thread(target=sampler_loop, daemon=True).start()


def list_procs(sort: str = "cpu", q: str = "", limit: int = 250) -> list:
    import psutil
    q = q.lower().strip()
    rows, seen = [], set()
    total = psutil.virtual_memory().total or 1
    for p in psutil.process_iter(["pid", "name", "username", "memory_info", "cmdline", "status", "num_threads"]):
        try:
            pid = p.info["pid"]
            seen.add(pid)
            pc = PROC_CACHE.get(pid)
            if pc is None or pc.create_time() != p.create_time():
                PROC_CACHE[pid] = pc = p
                pc.cpu_percent(None)
                cpu = 0.0
            else:
                cpu = pc.cpu_percent(None)
            mi = p.info.get("memory_info")
            rss = mi.rss if mi else 0
            cmd = " ".join(p.info.get("cmdline") or []) or (p.info.get("name") or "")
            row = {"pid": pid, "user": p.info.get("username") or "", "name": p.info.get("name") or "",
                   "cpu": round(cpu, 1), "rss": rss, "mem": round(rss * 100 / total, 1),
                   "status": p.info.get("status") or "", "threads": p.info.get("num_threads") or 0,
                   "cmd": cmd[:300]}
        except Exception:
            continue
        if q and q not in f"{row['pid']} {row['user']} {row['name']} {row['cmd']}".lower():
            continue
        rows.append(row)
    for pid in [k for k in PROC_CACHE if k not in seen]:
        PROC_CACHE.pop(pid, None)
    rows.sort(key=(lambda r: -r["rss"]) if sort == "mem" else (lambda r: (-r["cpu"], -r["rss"])))
    return rows[:max(1, min(limit, 500))]


# ── лог-ротатсия ва сабт
def trim_file(path: Path, limit: int, keep: int):
    try:
        if path.stat().st_size <= limit:
            return
        with open(path, "rb") as f:
            f.seek(-keep, 2)
            f.readline()  # сатри нопурраро партоед
            tail = f.read()
        with open(path, "r+b") as f:
            f.write(tail)
            f.truncate()
    except OSError:
        pass


def logrotator():
    time.sleep(20)
    while True:
        try:
            keep = max(1_000_000, LOG_MAX // 5)
            for d in (LOG_DIR, REC_DIR):
                if d.is_dir():
                    for f in d.iterdir():
                        if f.is_file() and f.suffix in (".log", ".out"):
                            trim_file(f, LOG_MAX, keep)
            # сабтҳои кӯҳнаи консол (>30 рӯз)
            if REC_DIR.is_dir():
                for f in REC_DIR.iterdir():
                    if f.is_file() and time.time() - f.stat().st_mtime > 30 * 86400:
                        f.unlink(missing_ok=True)
        except Exception as e:
            print("logrotator:", e, file=sys.stderr, flush=True)
        time.sleep(300)


class Recorder:
    """Сабти консол: фармонҳои воридшуда (аз ҳар «Enter») ва натиҷа (бо ҳадди миқдор)."""

    def __init__(self, cid: str):
        REC_DIR.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(REC_DIR, 0o700)
        except OSError:
            pass
        self.cid, self.line, self.esc = cid, bytearray(), False
        self.cmds = REC_DIR / f"{cid}.cmds.jsonl"
        self.out = REC_DIR / f"{cid}.out"
        self.lock = threading.Lock()
        self.size = 0

    def feed_in(self, data: bytes):
        with self.lock:
            for b in data:
                if self.esc:
                    if 0x40 <= b <= 0x7E and b != 0x5B and b != 0x4F:
                        self.esc = False
                    continue
                if b == 0x1B:
                    self.esc = True
                elif b in (0x0D, 0x0A):
                    s = self.line.decode("utf-8", "replace").strip()
                    self.line.clear()
                    if s:
                        self._w(self.cmds, json.dumps({"t": int(time.time()), "cmd": s[:2000]}, ensure_ascii=False) + "\n")
                elif b in (0x7F, 0x08):
                    if self.line:
                        self.line.pop()
                elif b == 0x03:
                    self.line.clear()
                elif b >= 0x20 or b == 0x09:
                    if len(self.line) < 4000:
                        self.line.append(b)

    def feed_out(self, data: bytes):
        if self.size > 8_000_000:
            return
        self.size += len(data)
        with self.lock:
            try:
                with open(self.out, "ab") as f:
                    f.write(data)
            except OSError:
                pass

    def _w(self, path: Path, s: str):
        try:
            with open(path, "a", encoding="utf-8") as f:
                f.write(s)
        except OSError:
            pass


# ── токенҳои AI
TOKEN_SEEN: dict = {}
SESSION_ONLY = ("/api/password", "/api/2fa", "/api/ai/", "/api/audit/clear", "/api/logout", "/api/backups", "/api/drive", "/api/remote-ai/")
AUDIT_SKIP = ("/api/login", "/api/logout", "/api/speedtest", "/api/webhook/")
SENSITIVE_KEY = re.compile(r"pass|token|secret|code|hash|key", re.I)


def ai_token_lookup(raw: str, ip: str = ""):
    if not raw.startswith("pnl_") or len(raw) > 100:
        return None
    h = hashlib.sha256(raw.encode()).hexdigest()
    try:
        toks = load_cfg().get("ai_tokens", [])
    except Exception:
        return None
    for t in toks:
        if hmac.compare_digest(t["hash"], h):
            TOKEN_SEEN[t["id"]] = (int(time.time()), ip)
            return t
    return None


# ───────────────────────── сервер ─────────────────────────
# ═══════════════════════ Google Drive: нусхаи эҳтиётӣ ═══════════════════════
# OAuth «device flow» (бе браузер дар сервер), скоп: drive.file (танҳо файлҳои худи панел).
import fnmatch, http.client, urllib.parse

DRIVE_STATE = CONF_DIR / "gdrive_state.json"
DRIVE_LOG = LOG_DIR / "gdrive.log"
DRIVE_SCOPE = "https://www.googleapis.com/auth/drive.file"
DRIVE_FOLDER = "application/vnd.google-apps.folder"
DRIVE_EXCL = ["node_modules", "venv", ".venv", "__pycache__", "*.pyc", ".cache", "*.log", ".git"]
DRIVE_DEF = {"client_id": "", "client_secret": "", "refresh_token": "", "email": "", "enabled": False,
             "hour": 0, "minute": 0, "keep": 3, "sources": [], "excludes": DRIVE_EXCL, "mirror_delete": False,
             "max_mb": 500, "folder_name": "", "folder_id": ""}
DRIVE_RUN = {"running": False, "cancel": False, "done": 0, "total": 0, "cur": "", "started": 0.0,
             "up": 0, "skip": 0, "err": 0, "trigger": ""}
_drive_lock = threading.Lock()
_drive_state_lock = threading.Lock()
_g_tok = {"v": "", "exp": 0.0}
_g_dev = {"code": "", "iv": 5, "exp": 0.0, "id": ""}


class DriveError(Exception):
    def __init__(self, code: str, msg: str = "", status: int = 0):
        super().__init__(msg or code)
        self.code, self.msg, self.status = code, msg, status


def dlog(msg: str):
    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        with open(DRIVE_LOG, "a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + msg.replace("\n", " ")[:500] + "\n")
    except OSError:
        pass


def drive_cfg() -> dict:
    d = dict(DRIVE_DEF)
    try:
        d.update(load_cfg().get("gdrive") or {})
    except Exception:
        pass
    return d


def drive_cfg_set(**kw):
    def f(c):
        c.setdefault("gdrive", {}).update(kw)
    mutate(f)


def drive_state() -> dict:
    try:
        st = json.loads(DRIVE_STATE.read_text("utf-8"))
    except Exception:
        st = {}
    st.setdefault("files", {})
    st.setdefault("dirs", {})
    st.setdefault("hist", [])
    return st


def drive_state_save(st: dict):
    with _drive_state_lock:
        CONF_DIR.mkdir(parents=True, exist_ok=True)
        tmp = DRIVE_STATE.with_suffix(".tmp")
        tmp.write_text(json.dumps(st, ensure_ascii=False), encoding="utf-8")
        os.chmod(tmp, 0o600)
        tmp.replace(DRIVE_STATE)


def _gh(method: str, url: str, headers=None, body=None, timeout: int = 60):
    u = urllib.parse.urlsplit(url)
    conn = http.client.HTTPSConnection(u.netloc, timeout=timeout)
    try:
        conn.request(method, u.path + ("?" + u.query if u.query else ""), body=body, headers=headers or {})
        r = conn.getresponse()
        return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read()
    finally:
        conn.close()


def _form(url: str, data: dict):
    s, _, d = _gh("POST", url, {"Content-Type": "application/x-www-form-urlencoded"},
                  urllib.parse.urlencode(data).encode(), 30)
    try:
        j = json.loads(d or b"{}")
    except ValueError:
        j = {}
    return s, j


def drive_token(cfg: dict = None) -> str:
    cfg = cfg or drive_cfg()
    if _g_tok["v"] and time.time() < _g_tok["exp"] - 60:
        return _g_tok["v"]
    if not (cfg["client_id"] and cfg["refresh_token"]):
        raise DriveError("drive_conn")
    try:
        s, j = _form("https://oauth2.googleapis.com/token", {
            "client_id": cfg["client_id"], "client_secret": cfg["client_secret"],
            "refresh_token": cfg["refresh_token"], "grant_type": "refresh_token"})
    except (OSError, http.client.HTTPException) as e:
        raise DriveError("drive_api", str(e))
    if s != 200:
        if j.get("error") == "invalid_grant":
            drive_cfg_set(refresh_token="")
            _g_tok["v"] = ""
            raise DriveError("drive_auth", "invalid_grant (reconnect)")
        raise DriveError("drive_auth", str(j.get("error_description") or j.get("error") or s))
    _g_tok.update(v=j["access_token"], exp=time.time() + int(j.get("expires_in", 3600)))
    return _g_tok["v"]


def gcall(method: str, url: str, headers=None, body=None, timeout: int = 60, okc=(200, 201, 204)):
    last = None
    for i in range(5):
        h = dict(headers or {})
        h["Authorization"] = "Bearer " + drive_token()
        try:
            s, rh, d = _gh(method, url, h, body, timeout)
        except (OSError, http.client.HTTPException) as e:
            last = e
            time.sleep(2 ** i)
            continue
        if s in okc:
            return s, rh, d
        if s == 401:
            _g_tok["exp"] = 0.0
            continue
        if s in (429, 500, 502, 503, 504):
            last = s
            time.sleep(2 ** i)
            continue
        raise DriveError("drive_api", f"{s} {d[:200].decode('utf-8', 'replace')}", s)
    raise DriveError("drive_api", f"retry limit: {last}")


def _q(s: str) -> str:
    return s.replace("\\", "\\\\").replace("'", "\\'")


def g_folder(name: str, parent: str) -> str:
    q = f"name = '{_q(name)}' and mimeType = '{DRIVE_FOLDER}' and '{parent}' in parents and trashed = false"
    _, _, d = gcall("GET", "https://www.googleapis.com/drive/v3/files?" + urllib.parse.urlencode(
        {"q": q, "fields": "files(id)", "pageSize": 1}))
    fl = json.loads(d).get("files") or []
    if fl:
        return fl[0]["id"]
    _, _, d = gcall("POST", "https://www.googleapis.com/drive/v3/files?fields=id",
                    {"Content-Type": "application/json"},
                    json.dumps({"name": name, "mimeType": DRIVE_FOLDER, "parents": [parent]}).encode())
    return json.loads(d)["id"]


def g_root(cfg: dict, st: dict) -> str:
    rid = cfg.get("folder_id")
    if rid:
        try:
            _, _, d = gcall("GET", f"https://www.googleapis.com/drive/v3/files/{rid}?fields=id,trashed")
            if not json.loads(d).get("trashed"):
                return rid
        except DriveError as e:
            if e.status != 404:
                raise
    name = (cfg.get("folder_name") or "").strip() or f"Alita Backup - {socket.gethostname()}"
    rid = g_folder(name, "root")
    drive_cfg_set(folder_id=rid)
    st["dirs"], st["files"] = {}, {}
    return rid


def g_ensure_dir(rel: str, root_id: str, st: dict) -> str:
    rel = rel.strip("/")
    if not rel or rel == ".":
        return root_id
    cur, parent = "", root_id
    for part in rel.split("/"):
        cur = cur + "/" + part if cur else part
        fid = st["dirs"].get(cur)
        if not fid:
            fid = g_folder(part, parent)
            st["dirs"][cur] = fid
        parent = fid
    return parent


def md5_file(p: Path) -> str:
    h = hashlib.md5()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def g_upload(p: Path, name: str, parent: str, file_id: str = None) -> dict:
    size = p.stat().st_size
    meta = {"name": name} if file_id else {"name": name, "parents": [parent]}
    method = "PATCH" if file_id else "POST"
    base = "https://www.googleapis.com/upload/drive/v3/files" + (f"/{file_id}" if file_id else "")
    if size <= 5 * 1024 * 1024:
        bd = secrets.token_hex(12)
        with open(p, "rb") as f:
            content = f.read()
        body = (f"--{bd}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{json.dumps(meta)}\r\n"
                f"--{bd}\r\nContent-Type: application/octet-stream\r\n\r\n").encode() + content + f"\r\n--{bd}--".encode()
        _, _, d = gcall(method, base + "?uploadType=multipart&fields=id,md5Checksum",
                        {"Content-Type": f"multipart/related; boundary={bd}"}, body, 120)
        return json.loads(d)
    _, rh, _ = gcall(method, base + "?uploadType=resumable&fields=id,md5Checksum",
                     {"Content-Type": "application/json; charset=UTF-8", "X-Upload-Content-Length": str(size)},
                     json.dumps(meta).encode())
    loc = rh.get("location")
    if not loc:
        raise DriveError("drive_api", "no upload session")
    pos, chunk = 0, 8 * 1024 * 1024
    with open(p, "rb") as f:
        while True:
            if DRIVE_RUN["cancel"]:
                raise DriveError("drive_cancel")
            f.seek(pos)
            data = f.read(chunk)
            hdr = {"Content-Length": str(len(data)), "Content-Range": f"bytes {pos}-{pos + len(data) - 1}/{size}"}
            for i in range(5):
                try:
                    s, rh2, d = _gh("PUT", loc, hdr, data, 180)
                except (OSError, http.client.HTTPException):
                    time.sleep(2 ** i)
                    continue
                if s in (200, 201):
                    return json.loads(d)
                if s == 308:
                    rg = rh2.get("range")
                    pos = int(rg.split("-")[1]) + 1 if rg else 0
                    break
                if s in (500, 502, 503, 504):
                    time.sleep(2 ** i)
                    continue
                raise DriveError("drive_api", f"{s} {d[:150]!r}", s)
            else:
                raise DriveError("drive_api", "upload failed")


def g_prune(fid: str, keep: int):
    """Танҳо `keep` нусхаи охири файл дар Drive мемонад."""
    try:
        _, _, d = gcall("GET", f"https://www.googleapis.com/drive/v3/files/{fid}/revisions?"
                        + urllib.parse.urlencode({"fields": "revisions(id,modifiedTime)", "pageSize": 200}, safe="(),"))
        revs = sorted(json.loads(d).get("revisions") or [], key=lambda r: r.get("modifiedTime", ""))
        for r in revs[:-keep] if len(revs) > keep else []:
            try:
                gcall("DELETE", f"https://www.googleapis.com/drive/v3/files/{fid}/revisions/{r['id']}")
            except DriveError:
                pass
    except DriveError as e:
        dlog(f"prune {fid}: {e.msg}")


DRIVE_NEVER = (".ssh", ".gnupg")


def drive_secret_dirs():
    return [CONF_DIR.resolve(), (Path.home() / ".ssh").resolve(), (ROOT / ".ssh").resolve(), (ROOT / ".gnupg").resolve()]


def drive_excluded(rel: str, patterns) -> bool:
    parts = rel.split("/")
    for pat in patterns:
        if "/" in pat:
            if fnmatch.fnmatch(rel, pat):
                return True
        elif any(fnmatch.fnmatch(x, pat) for x in parts):
            return True
    return False


def drive_files(cfg: dict):
    """(rel, Path, stat) — ҳамаи файлҳои сарчашмаҳо; сирри панел ва .ssh ҳеҷ гоҳ нест."""
    secret, seen = drive_secret_dirs(), set()
    ex = cfg["excludes"]
    for s in cfg["sources"]:
        base = (ROOT / str(s.get("path", "")).lstrip("/")).resolve()
        if base != ROOT and ROOT not in base.parents:
            continue
        if any(base == sd or sd in base.parents for sd in secret) or any(x in DRIVE_NEVER for x in base.parts):
            continue
        if base.is_file():
            walk = [(str(base.parent), [], [base.name])]
        elif base.is_dir():
            walk = os.walk(base, followlinks=False)
        else:
            continue
        for dp, dns, fns in walk:
            dpp = Path(dp)
            keep = []
            for dn in dns:
                full = dpp / dn
                rel = os.path.relpath(full, ROOT).replace(os.sep, "/")
                if (dn in DRIVE_NEVER or full.is_symlink() or drive_excluded(rel, ex)
                        or any(full.resolve() == sd for sd in secret)):
                    continue
                keep.append(dn)
            dns[:] = keep
            for fn in fns:
                full = dpp / fn
                rel = os.path.relpath(full, ROOT).replace(os.sep, "/")
                if rel in seen or full.is_symlink() or drive_excluded(rel, ex) or any(x in DRIVE_NEVER for x in rel.split("/")):
                    continue
                try:
                    stt = full.stat()
                except OSError:
                    continue
                if not full.is_file():
                    continue
                seen.add(rel)
                yield rel, full, stt


def drive_sync(trigger: str = "manual", actor: str = "panel") -> bool:
    if not _drive_lock.acquire(blocking=False):
        return False
    R = DRIVE_RUN
    R.update(running=True, cancel=False, done=0, total=0, cur="", started=time.time(), up=0, skip=0, err=0, trigger=trigger)
    t0, up, skip, err, nbytes, msg = time.time(), 0, 0, 0, 0, ""
    st = {}
    try:
        cfg = drive_cfg()
        if not cfg["refresh_token"]:
            raise DriveError("drive_conn")
        st = drive_state()
        drive_token(cfg)
        root_id = g_root(cfg, st)
        files = list(drive_files(cfg))
        R["total"] = len(files)
        keep = max(1, min(10, int(cfg["keep"])))
        max_b = int(cfg["max_mb"]) * 1048576
        seen, last_save = set(), time.time()
        dlog(f"start ({trigger}): {len(files)} files")
        for rel, p, stt in files:
            if R["cancel"]:
                msg = "cancelled"
                break
            R["cur"] = rel
            seen.add(rel)
            try:
                if stt.st_size > max_b:
                    skip += 1
                    continue
                rec = st["files"].get(rel)
                mt = int(stt.st_mtime_ns)
                if rec and rec.get("size") == stt.st_size and rec.get("mt") == mt and rec.get("id"):
                    skip += 1
                    continue
                md5 = md5_file(p)
                if rec and rec.get("id") and rec.get("md5") == md5:
                    rec.update(size=stt.st_size, mt=mt)
                    skip += 1
                    continue
                name = os.path.basename(rel)
                try:
                    res = g_upload(p, name, g_ensure_dir(os.path.dirname(rel), root_id, st), rec.get("id") if rec else None)
                except DriveError as e:
                    if e.status != 404:
                        raise
                    st["dirs"] = {}
                    rec = None
                    res = g_upload(p, name, g_ensure_dir(os.path.dirname(rel), root_id, st), None)
                fid = res["id"]
                if rec and rec.get("id") == fid:
                    g_prune(fid, keep)
                st["files"][rel] = {"id": fid, "size": stt.st_size, "mt": mt, "md5": md5}
                up += 1
                nbytes += stt.st_size
            except DriveError as e:
                if e.code in ("drive_auth", "drive_conn", "drive_cancel"):
                    msg = e.code if e.code != "drive_cancel" else "cancelled"
                    break
                err += 1
                dlog(f"{rel}: {e.msg}")
            except OSError as e:
                err += 1
                dlog(f"{rel}: {e}")
            finally:
                R.update(done=R["done"] + 1, up=up, skip=skip, err=err)
                if time.time() - last_save > 20:
                    drive_state_save(st)
                    last_save = time.time()
        if cfg["mirror_delete"] and not msg:
            roots = [(str(s.get("path", "")).strip("/")) for s in cfg["sources"]]
            for rel in list(st["files"]):
                if rel in seen or (ROOT / rel).exists():
                    continue
                if not any(r == "" or rel == r or rel.startswith(r + "/") for r in roots):
                    continue
                try:
                    gcall("PATCH", f"https://www.googleapis.com/drive/v3/files/{st['files'][rel]['id']}",
                          {"Content-Type": "application/json"}, json.dumps({"trashed": True}).encode())
                    del st["files"][rel]
                except DriveError as e:
                    if e.status == 404:
                        del st["files"][rel]
                    else:
                        err += 1
                        dlog(f"trash {rel}: {e.msg}")
        return True
    except DriveError as e:
        msg = e.code
        err += 1
        dlog(f"error: {e.code} {e.msg}")
        return True
    except Exception as e:  # noqa: BLE001
        msg = "error"
        err += 1
        dlog(f"error: {e!r}")
        return True
    finally:
        try:
            if st:
                h = {"ts": int(time.time()), "trigger": trigger, "up": up, "skip": skip, "err": err,
                     "bytes": nbytes, "secs": int(time.time() - t0), "msg": msg}
                st["hist"] = (st.get("hist") or [])[-14:] + [h]
                st["last"] = h
                drive_state_save(st)
            dlog(f"done: uploaded {up}, unchanged {skip}, errors {err}, {nbytes} bytes {msg}")
            audit(actor, "drive.sync", f"{trigger}: +{up} ={skip} !{err}", ok=(err == 0))
        except Exception:  # noqa: BLE001
            pass
        R.update(running=False, cur="")
        _drive_lock.release()


def drive_next_run(cfg: dict, st: dict):
    now = time.time()
    lt = time.localtime(now)
    today = time.strftime("%Y-%m-%d", lt)
    t = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, int(cfg["hour"]), int(cfg["minute"]), 0, 0, 0, -1))
    if t <= now or st.get("auto_day") == today:
        t += 86400
    return int(t)


def drive_scheduler():
    time.sleep(30)
    while True:
        try:
            cfg = drive_cfg()
            if cfg["enabled"] and cfg["refresh_token"] and cfg["sources"] and not DRIVE_RUN["running"]:
                lt = time.localtime()
                today = time.strftime("%Y-%m-%d", lt)
                diff = lt.tm_hour * 60 + lt.tm_min - (int(cfg["hour"]) * 60 + int(cfg["minute"]))
                st = drive_state()
                if 0 <= diff <= 180 and st.get("auto_day") != today:
                    st["auto_day"] = today
                    drive_state_save(st)
                    threading.Thread(target=drive_sync, args=("auto", "scheduler"), daemon=True).start()
        except Exception as e:  # noqa: BLE001
            print("drive_scheduler:", e, file=sys.stderr, flush=True)
        time.sleep(30)


def drive_dev_start(cfg: dict) -> dict:
    if not (cfg["client_id"] and cfg["client_secret"]):
        raise DriveError("drive_cfg")
    try:
        s, j = _form("https://oauth2.googleapis.com/device/code", {"client_id": cfg["client_id"], "scope": DRIVE_SCOPE})
    except (OSError, http.client.HTTPException) as e:
        raise DriveError("drive_api", str(e))
    if s != 200:
        raise DriveError("drive_auth", str(j.get("error_description") or j.get("error") or s))
    _g_dev.update(code=j["device_code"], iv=int(j.get("interval", 5)), exp=time.time() + int(j.get("expires_in", 1800)),
                  id=cfg["client_id"])
    return {"user_code": j["user_code"], "url": j.get("verification_url") or j.get("verification_uri") or "https://www.google.com/device",
            "interval": _g_dev["iv"], "expires": int(j.get("expires_in", 1800))}


def drive_dev_poll() -> dict:
    cfg = drive_cfg()
    if not _g_dev["code"] or time.time() > _g_dev["exp"]:
        return {"status": "expired"}
    try:
        s, j = _form("https://oauth2.googleapis.com/token", {
            "client_id": cfg["client_id"], "client_secret": cfg["client_secret"], "device_code": _g_dev["code"],
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code"})
    except (OSError, http.client.HTTPException):
        return {"status": "pending"}
    if s == 200 and j.get("refresh_token"):
        _g_dev["code"] = ""
        _g_tok.update(v=j["access_token"], exp=time.time() + int(j.get("expires_in", 3600)))
        email = ""
        try:
            _, _, d = _gh("GET", "https://www.googleapis.com/drive/v3/about?fields=user(emailAddress)",
                          {"Authorization": "Bearer " + j["access_token"]}, None, 20)
            email = (json.loads(d).get("user") or {}).get("emailAddress", "")
        except Exception:  # noqa: BLE001
            pass
        drive_cfg_set(refresh_token=j["refresh_token"], email=email, folder_id="")
        drive_state_save({"files": {}, "dirs": {}, "hist": []})
        return {"status": "ok", "email": email}
    e = j.get("error", "")
    if e in ("authorization_pending", "slow_down"):
        return {"status": "pending"}
    if e == "access_denied":
        _g_dev["code"] = ""
        return {"status": "denied"}
    if e == "expired_token":
        return {"status": "expired"}
    return {"status": "error", "msg": str(j.get("error_description") or e or s)}



# ═══════════════════════ DefeQov Remote AI / MCP ═══════════════════════
# MCP-compatible tool gateway for controlled remote management.
# Transport: JSON-RPC 2.0 over HTTPS (POST /mcp). Auth: Bearer pnl_mcp_* token.
# Dangerous tools require admin approval in the panel UI.

RAI_DIR = CONF_DIR / "remote_ai"
RAI_PENDING = RAI_DIR / "pending.json"
RAI_ACT = RAI_DIR / "activity.jsonl"
RAI_STATE = RAI_DIR / "state.json"
RAI_LOCK = threading.RLock()
RAI_RATE: dict = {}  # key -> [timestamps]
RAI_SSE: dict = {}   # session_id -> queue

# Tools that always need human approval before execution
RAI_APPROVAL_TOOLS = {
    "write_file", "edit_file", "execute_command", "service_restart",
    "backup_create", "delete_path",
}
# Read-only / safe tools
RAI_SAFE_TOOLS = {
    "list_files", "read_file", "system_status", "service_status", "backup_list",
    "list_bots", "list_webs", "ping",
}

# Default allowlist prefixes for execute_command (shell not full free-form)
RAI_CMD_ALLOW = [
    "ls", "pwd", "whoami", "uname", "df", "free", "uptime", "date", "echo",
    "cat", "head", "tail", "wc", "find", "du", "stat", "file", "ps",
    "systemctl status", "systemctl is-active", "systemctl is-enabled",
    "docker ps", "docker images", "docker stats", "git status", "git log",
    "git pull", "git fetch", "python3 --version", "pip list", "pip show",
    "nginx -t", "caddy validate",
]

RAI_DEF = {
    "enabled": False,
    "token_hash": "",
    "token_hint": "",
    "require_approval": True,
    "cmd_allow": RAI_CMD_ALLOW[:],
    "rate_per_min": 60,
    "max_read_bytes": 512_000,
    "max_write_bytes": 256_000,
    "blocked_globs": [".env", ".env.*", "*.pem", "*.key", "id_rsa*", "id_ed25519*",
                      "authorized_keys", "config.json", "*.secret"],
    "notes": "",
}


def rai_cfg() -> dict:
    d = dict(RAI_DEF)
    try:
        d.update(load_cfg().get("remote_ai") or {})
    except Exception:
        pass
    if not isinstance(d.get("cmd_allow"), list):
        d["cmd_allow"] = RAI_CMD_ALLOW[:]
    return d


def rai_cfg_set(**kw):
    def f(c):
        c.setdefault("remote_ai", {}).update(kw)
    mutate(f)


def rai_ensure():
    RAI_DIR.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(RAI_DIR, 0o700)
    except OSError:
        pass


def rai_state() -> dict:
    rai_ensure()
    try:
        return json.loads(RAI_STATE.read_text("utf-8"))
    except Exception:
        return {"started": 0, "calls": 0, "last_call": 0, "last_error": "", "last_tool": ""}


def rai_state_save(st: dict):
    rai_ensure()
    tmp = RAI_STATE.with_suffix(".tmp")
    tmp.write_text(json.dumps(st, ensure_ascii=False), encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(RAI_STATE)


def rai_act(actor: str, tool: str, detail: str = "", ok: bool = True, ip: str = "", extra: dict = None):
    rec = {"t": int(time.time()), "actor": actor, "tool": tool, "detail": short(detail, 400),
           "ok": bool(ok), "ip": ip}
    if extra:
        rec.update(extra)
    try:
        rai_ensure()
        with RAI_LOCK:
            with open(RAI_ACT, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            try:
                if RAI_ACT.stat().st_size > 1_500_000:
                    lines = RAI_ACT.read_text("utf-8", "replace").splitlines()[-2000:]
                    RAI_ACT.write_text("\n".join(lines) + "\n", encoding="utf-8")
            except OSError:
                pass
        os.chmod(RAI_ACT, 0o600)
    except Exception:
        pass
    audit(actor, f"mcp.{tool}", detail, ok, ip)


def rai_read_act(limit: int = 100, q: str = "") -> list:
    try:
        with open(RAI_ACT, "rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - 800_000))
            raw = f.read().decode("utf-8", "replace")
    except OSError:
        return []
    out, q = [], (q or "").lower().strip()
    for line in reversed(raw.splitlines()):
        try:
            r = json.loads(line)
        except Exception:
            continue
        if q and q not in (r.get("tool", "") + " " + r.get("detail", "") + " " + r.get("actor", "")).lower():
            continue
        out.append(r)
        if len(out) >= limit:
            break
    return out


def rai_pending_load() -> list:
    try:
        return json.loads(RAI_PENDING.read_text("utf-8"))
    except Exception:
        return []


def rai_pending_save(items: list):
    rai_ensure()
    tmp = RAI_PENDING.with_suffix(".tmp")
    tmp.write_text(json.dumps(items, ensure_ascii=False, indent=2), encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(RAI_PENDING)


def rai_rate_ok(key: str, limit: int) -> bool:
    now = time.time()
    with RAI_LOCK:
        arr = [t for t in RAI_RATE.get(key, []) if now - t < 60]
        if len(arr) >= max(5, limit):
            RAI_RATE[key] = arr
            return False
        arr.append(now)
        RAI_RATE[key] = arr
        return True


def rai_token_lookup(raw: str):
    if not raw or not raw.startswith("pnl_mcp_") or len(raw) > 120:
        return None
    cfg = rai_cfg()
    if not cfg.get("enabled") or not cfg.get("token_hash"):
        return None
    h = hashlib.sha256(raw.encode()).hexdigest()
    if hmac.compare_digest(cfg["token_hash"], h):
        return {"name": "mcp", "scope": "mcp"}
    return None


def rai_path_blocked(rel: str, cfg: dict = None) -> bool:
    cfg = cfg or rai_cfg()
    name = Path(rel).name
    parts = Path(rel).parts
    for g in cfg.get("blocked_globs") or []:
        if fnmatch.fnmatch(name, g) or fnmatch.fnmatch(rel, g):
            return True
    # always block secrets
    low = rel.lower().replace("\\", "/")
    if any(x in low for x in (".ssh/", ".gnupg/", "id_rsa", "id_ed25519", "authorized_keys")):
        return True
    if name in ("config.json", ".panel"):
        return True
    try:
        full = (ROOT / rel.lstrip("/")).resolve()
        for sd in drive_secret_dirs():
            if full == sd or sd in full.parents or full == CONF_DIR or CONF_DIR in full.parents:
                return True
    except Exception:
        return True
    return False


def rai_cmd_allowed(cmd: str, allow: list) -> bool:
    c = " ".join((cmd or "").strip().split())
    if not c or len(c) > 500 or any(x in c for x in (";", "&&", "||", "`", "$(", "\n", "|", ">", "<")):
        return False
    # no path escape tricks toward secrets
    if "../" in c or c.startswith("/"):
        # absolute paths limited; still check allowlist first token
        pass
    for a in allow:
        a = a.strip()
        if not a:
            continue
        if c == a or c.startswith(a + " "):
            return True
    return False


def rai_tool_defs() -> list:
    """MCP tools/list payload."""
    return [
        {"name": "ping", "description": "Health check. Returns panel version and time.",
         "inputSchema": {"type": "object", "properties": {}}},
        {"name": "system_status", "description": "CPU, RAM, disk, uptime, load.",
         "inputSchema": {"type": "object", "properties": {}}},
        {"name": "list_files", "description": "List files/dirs under a path relative to home.",
         "inputSchema": {"type": "object", "properties": {
             "path": {"type": "string", "description": "Relative path (default: home root)"},
             "limit": {"type": "integer", "description": "Max entries (default 200)"}},
             "required": []}},
        {"name": "read_file", "description": "Read a text file (size-limited).",
         "inputSchema": {"type": "object", "properties": {
             "path": {"type": "string"}, "max_bytes": {"type": "integer"}},
             "required": ["path"]}},
        {"name": "write_file", "description": "Write/overwrite a text file. Requires admin approval when enabled.",
         "inputSchema": {"type": "object", "properties": {
             "path": {"type": "string"}, "content": {"type": "string"}},
             "required": ["path", "content"]}},
        {"name": "edit_file", "description": "Replace a substring in a file once. Requires approval when enabled.",
         "inputSchema": {"type": "object", "properties": {
             "path": {"type": "string"}, "old": {"type": "string"}, "new": {"type": "string"}},
             "required": ["path", "old", "new"]}},
        {"name": "execute_command", "description": "Run an allowlisted shell command. Requires approval when enabled.",
         "inputSchema": {"type": "object", "properties": {
             "cmd": {"type": "string"}, "cwd": {"type": "string"}, "timeout": {"type": "integer"}},
             "required": ["cmd"]}},
        {"name": "service_status", "description": "systemd unit status.",
         "inputSchema": {"type": "object", "properties": {
             "name": {"type": "string"}}, "required": ["name"]}},
        {"name": "service_restart", "description": "Restart a systemd service. Requires approval.",
         "inputSchema": {"type": "object", "properties": {
             "name": {"type": "string"}}, "required": ["name"]}},
        {"name": "backup_list", "description": "List panel-created backups.",
         "inputSchema": {"type": "object", "properties": {}}},
        {"name": "backup_create", "description": "Create a .tar.gz backup of a folder. Requires approval.",
         "inputSchema": {"type": "object", "properties": {
             "path": {"type": "string", "description": "Relative folder path"}},
             "required": ["path"]}},
        {"name": "list_bots", "description": "List always-on tasks/bots and their state.",
         "inputSchema": {"type": "object", "properties": {}}},
        {"name": "list_webs", "description": "List web apps and status.",
         "inputSchema": {"type": "object", "properties": {}}},
    ]


def rai_exec_tool(name: str, args: dict, actor: str = "mcp", ip: str = "") -> dict:
    """Execute a tool. Returns {"ok": bool, "result": ..., "error": ...}."""
    import psutil
    cfg = rai_cfg()
    args = args or {}
    try:
        if name == "ping":
            return {"ok": True, "result": {"version": VERSION, "ts": int(time.time()), "host": socket.gethostname()}}

        if name == "system_status":
            vm, du = psutil.virtual_memory(), shutil.disk_usage(ROOT)
            return {"ok": True, "result": {
                "cpu": SAMPLE.get("cpu", 0), "ram_percent": vm.percent, "ram_used": vm.used, "ram_total": vm.total,
                "disk_percent": round(du.used / du.total * 100, 1), "disk_used": du.used, "disk_total": du.total,
                "uptime": int(time.time() - psutil.boot_time()),
                "load": list(os.getloadavg()) if hasattr(os, "getloadavg") else [],
            }}

        if name == "list_files":
            rel = str(args.get("path") or "").strip().lstrip("/")
            if rai_path_blocked(rel, cfg):
                return {"ok": False, "error": "path blocked"}
            full = safe(rel)
            if not full.exists():
                return {"ok": False, "error": "not found"}
            if not full.is_dir():
                return {"ok": False, "error": "not a directory"}
            lim = max(1, min(int(args.get("limit") or 200), 500))
            items = []
            for e in sorted(full.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower()))[:lim]:
                try:
                    st = e.stat()
                    items.append({"name": e.name, "dir": e.is_dir(), "size": st.st_size if e.is_file() else 0,
                                  "mtime": int(st.st_mtime)})
                except OSError:
                    continue
            return {"ok": True, "result": {"path": rel, "items": items}}

        if name == "read_file":
            rel = str(args.get("path") or "").strip().lstrip("/")
            if not rel or rai_path_blocked(rel, cfg):
                return {"ok": False, "error": "path blocked or empty"}
            full = safe(rel)
            if not full.is_file():
                return {"ok": False, "error": "not a file"}
            mx = min(int(args.get("max_bytes") or cfg["max_read_bytes"]), cfg["max_read_bytes"])
            data = full.read_bytes()[:mx]
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                return {"ok": False, "error": "binary file"}
            return {"ok": True, "result": {"path": rel, "content": text, "truncated": len(data) >= full.stat().st_size}}

        if name == "write_file":
            rel = str(args.get("path") or "").strip().lstrip("/")
            content = args.get("content")
            if content is None or not rel or rai_path_blocked(rel, cfg):
                return {"ok": False, "error": "invalid path or content"}
            if len(content.encode("utf-8")) > cfg["max_write_bytes"]:
                return {"ok": False, "error": "content too large"}
            full = safe(rel)
            full.parent.mkdir(parents=True, exist_ok=True)
            tmp = full.with_suffix(full.suffix + ".tmp")
            tmp.write_text(content, encoding="utf-8")
            tmp.replace(full)
            return {"ok": True, "result": {"path": rel, "bytes": len(content.encode("utf-8"))}}

        if name == "edit_file":
            rel = str(args.get("path") or "").strip().lstrip("/")
            old, new = args.get("old"), args.get("new")
            if not rel or old is None or new is None or rai_path_blocked(rel, cfg):
                return {"ok": False, "error": "invalid args"}
            full = safe(rel)
            if not full.is_file():
                return {"ok": False, "error": "not a file"}
            text = full.read_text("utf-8")
            if old not in text:
                return {"ok": False, "error": "old text not found"}
            text2 = text.replace(old, new, 1)
            if len(text2.encode("utf-8")) > cfg["max_write_bytes"] * 4:
                return {"ok": False, "error": "result too large"}
            full.write_text(text2, encoding="utf-8")
            return {"ok": True, "result": {"path": rel, "replaced": 1}}

        if name == "execute_command":
            if NO_EXEC:
                return {"ok": False, "error": "exec disabled"}
            cmd = str(args.get("cmd") or "").strip()
            if not rai_cmd_allowed(cmd, cfg.get("cmd_allow") or []):
                return {"ok": False, "error": "command not in allowlist"}
            cwd = str(args.get("cwd") or "").strip().lstrip("/")
            d = safe(cwd)
            if not d.is_dir():
                return {"ok": False, "error": "bad cwd"}
            timeout = max(1, min(int(args.get("timeout") or 30), 60))
            # use shell only for allowlisted simple commands
            rc, out, err = run(["bash", "-c", cmd], timeout=timeout, cwd=str(d))
            return {"ok": True, "result": {"rc": rc, "out": (out or "")[-15000:], "err": (err or "")[-4000:]}}

        if name == "service_status":
            unit = str(args.get("name") or "").strip()
            if not SVC_RE.match(unit):
                return {"ok": False, "error": "bad service name"}
            rc, out, err = run_priv(["systemctl", "show", unit, "--no-page",
                                     "-p", "ActiveState", "-p", "SubState", "-p", "Description", "-p", "UnitFileState"], 10)
            if rc == 127:
                return {"ok": False, "error": "systemctl not available"}
            info = {}
            for line in (out or "").splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    info[k] = v
            return {"ok": True, "result": info}

        if name == "service_restart":
            unit = str(args.get("name") or "").strip()
            if not SVC_RE.match(unit):
                return {"ok": False, "error": "bad service name"}
            if unit in ("ssh", "sshd", "defeqov-panel", "caddy"):
                return {"ok": False, "error": "critical service protected"}
            rc, out, err = run_priv(["systemctl", "restart", unit], 30)
            return {"ok": rc == 0, "result": {"rc": rc, "out": short(out), "err": short(err)}, "error": short(err) if rc else None}

        if name == "backup_list":
            items = []
            if BACKUP_DIR.is_dir():
                for f in BACKUP_DIR.iterdir():
                    if f.is_file() and f.name.endswith(".tar.gz"):
                        st = f.stat()
                        items.append({"name": f.name, "size": st.st_size, "mtime": int(st.st_mtime)})
            items.sort(key=lambda x: -x["mtime"])
            return {"ok": True, "result": {"items": items[:50]}}

        if name == "backup_create":
            rel = str(args.get("path") or "").strip().lstrip("/")
            if rai_path_blocked(rel, cfg):
                return {"ok": False, "error": "path blocked"}
            src = safe(rel)
            if not src.exists():
                return {"ok": False, "error": "not found"}
            BACKUP_DIR.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(BACKUP_DIR, 0o700)
            except OSError:
                pass
            stamp = time.strftime("%Y%m%d-%H%M%S")
            name_f = f"rai-{stamp}-{Path(rel or 'home').name}.tar.gz".replace(" ", "_")
            dest = BACKUP_DIR / name_f
            excl = ["--exclude=venv", "--exclude=.venv", "--exclude=node_modules", "--exclude=__pycache__"]
            rc, out, err = run(["tar", "-czf", str(dest)] + excl + ["-C", str(src if src.is_dir() else src.parent),
                                                                     src.name if not src.is_dir() else "."], timeout=120)
            if rc != 0 or not dest.exists():
                return {"ok": False, "error": short(err or out or "tar failed")}
            return {"ok": True, "result": {"name": name_f, "size": dest.stat().st_size}}

        if name == "list_bots":
            bots = []
            for b in load_cfg().get("bots", []):
                bots.append({"name": b["name"], "running": is_alive(b["name"]), "auto": bool(b.get("auto")),
                             "cwd": b.get("cwd", ""), "cmd": b.get("cmd", "")[:200]})
            return {"ok": True, "result": {"bots": bots}}

        if name == "list_webs":
            webs = []
            for w in load_cfg().get("webs", []):
                webs.append({"name": w["name"], "domain": w.get("domain", ""), "kind": w.get("kind"),
                             "enabled": w.get("enabled", True), "running": is_alive("web_" + w["name"]) if w.get("kind") in PROC_KINDS else None})
            return {"ok": True, "result": {"webs": webs}}

        return {"ok": False, "error": f"unknown tool: {name}"}
    except Exception as e:
        detail = getattr(e, "detail", None)
        if detail is not None:
            return {"ok": False, "error": str(detail)}
        return {"ok": False, "error": short(str(e), 200)}


def rai_needs_approval(tool: str, cfg: dict = None) -> bool:
    cfg = cfg or rai_cfg()
    if not cfg.get("require_approval", True):
        return False
    return tool in RAI_APPROVAL_TOOLS


def rai_queue_approval(tool: str, args: dict, actor: str, ip: str) -> dict:
    with RAI_LOCK:
        items = rai_pending_load()
        # expire old (>24h)
        now = int(time.time())
        items = [x for x in items if now - int(x.get("t", 0)) < 86400]
        if len(items) >= 50:
            return {"ok": False, "error": "too many pending approvals"}
        pid = secrets.token_hex(8)
        rec = {"id": pid, "t": now, "tool": tool, "args": args, "actor": actor, "ip": ip, "status": "pending"}
        # never store huge content in pending — truncate
        if "content" in rec["args"] and isinstance(rec["args"]["content"], str) and len(rec["args"]["content"]) > 20000:
            rec["args"] = dict(rec["args"])
            rec["args"]["content"] = rec["args"]["content"][:20000] + "\n…[truncated]"
            rec["truncated"] = True
        items.append(rec)
        rai_pending_save(items)
        rai_act(actor, tool, f"pending approval {pid}", True, ip, {"pending_id": pid})
        return {"ok": True, "pending": True, "approval_id": pid,
                "message": "This action requires administrator approval in DefeQov Panel → Remote AI → Permissions."}


def rai_handle_call(tool: str, arguments: dict, actor: str, ip: str) -> dict:
    cfg = rai_cfg()
    if not cfg.get("enabled"):
        return {"ok": False, "error": "Remote AI / MCP is disabled"}
    if tool not in {t["name"] for t in rai_tool_defs()}:
        return {"ok": False, "error": f"unknown tool: {tool}"}
    if rai_needs_approval(tool, cfg):
        return rai_queue_approval(tool, arguments or {}, actor, ip)
    res = rai_exec_tool(tool, arguments or {}, actor, ip)
    rai_act(actor, tool, short(json.dumps(arguments or {}, ensure_ascii=False)[:200]), res.get("ok", False), ip)
    st = rai_state()
    st["calls"] = int(st.get("calls", 0)) + 1
    st["last_call"] = int(time.time())
    st["last_tool"] = tool
    if not res.get("ok"):
        st["last_error"] = res.get("error", "")
    rai_state_save(st)
    return res


def rai_mcp_dispatch(msg: dict, actor: str, ip: str) -> dict:
    """Handle one JSON-RPC MCP-style request."""
    mid = msg.get("id")
    method = msg.get("method") or ""
    params = msg.get("params") or {}

    def ok(result):
        return {"jsonrpc": "2.0", "id": mid, "result": result}

    def err(code, message, data=None):
        e = {"code": code, "message": message}
        if data is not None:
            e["data"] = data
        return {"jsonrpc": "2.0", "id": mid, "error": e}

    if method in ("initialize", "notifications/initialized"):
        if method == "initialize":
            return ok({
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "DefeQov Remote AI", "version": VERSION},
            })
        return ok({})

    if method in ("tools/list", "tools/listChanged"):
        return ok({"tools": rai_tool_defs()})

    if method == "tools/call":
        name = (params.get("name") or "").strip()
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            return err(-32602, "arguments must be an object")
        res = rai_handle_call(name, arguments, actor, ip)
        if res.get("pending"):
            text = json.dumps(res, ensure_ascii=False)
            return ok({"content": [{"type": "text", "text": text}], "isError": False, "pendingApproval": True})
        if not res.get("ok"):
            return ok({"content": [{"type": "text", "text": res.get("error") or "error"}], "isError": True})
        text = json.dumps(res.get("result"), ensure_ascii=False, indent=2)
        return ok({"content": [{"type": "text", "text": text}], "isError": False})

    if method == "ping":
        return ok({})

    return err(-32601, f"Method not found: {method}")


def build_app():
    import psutil
    from typing import Optional
    from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request, Response, WebSocket
    from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
    from pydantic import BaseModel

    start_sampler()
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.exception_handler(OSError)
    async def oserr(request, exc):
        return JSONResponse({"detail": exc.strerror or str(exc)}, status_code=400)

    def client_ip(request: Request) -> str:
        return request.headers.get("x-forwarded-for", request.client.host if request.client else "").split(",")[0].strip()

    def auth(request: Request):
        if check_tok(request.cookies.get("tok")):
            request.state.actor = "panel"
            return
        h = request.headers.get("authorization", "")
        if h[:7].lower() == "bearer ":
            tk = ai_token_lookup(h[7:].strip(), client_ip(request))
            if tk:
                p = request.url.path
                if p.startswith(SESSION_ONLY):
                    raise HTTPException(403, "e:session_only")
                if request.method not in ("GET", "HEAD") and tk["scope"] != "full":
                    raise HTTPException(403, "e:ai_readonly")
                request.state.actor = "ai:" + tk["name"]
                return
        raise HTTPException(401, "e:auth")

    async def audit_dep(request: Request):
        ACTOR_CV.set(getattr(request.state, "actor", "panel"))
        if request.method in ("POST", "PUT", "DELETE", "PATCH"):
            ct = request.headers.get("content-type", "")
            try:
                cl = int(request.headers.get("content-length", "0") or 0)
            except ValueError:
                cl = 0
            if "json" in ct and 0 < cl <= 20000 and request.url.path != "/api/upload":
                try:
                    d = json.loads(await request.body())
                    if isinstance(d, dict):
                        parts = []
                        for k, v in list(d.items())[:8]:
                            v = f"<{len(str(v))} chars>" if k in ("content", "raw", "items") else ("***" if SENSITIVE_KEY.search(k) else v)
                            parts.append(f"{k}={short(str(v), 80)}")
                        request.state.note = " ".join(parts)
                except Exception:
                    pass

    api = APIRouter(prefix="/api", dependencies=[Depends(auth), Depends(audit_dep)])

    @app.middleware("http")
    async def audit_mw(request: Request, call_next):
        resp = await call_next(request)
        try:
            p = request.url.path
            if request.method in ("POST", "PUT", "DELETE", "PATCH") and p.startswith("/api/") and not p.startswith(AUDIT_SKIP):
                actor = getattr(request.state, "actor", "")
                if actor:
                    audit(actor, f"{request.method} {p}", getattr(request.state, "note", ""), resp.status_code < 400, client_ip(request))
        except Exception:
            pass
        return resp

    class Login(BaseModel):
        password: str
        code: str = ""

    class PathBody(BaseModel):
        path: str

    class WriteBody(BaseModel):
        path: str
        content: str

    class RenameBody(BaseModel):
        path: str
        new: str

    class BotBody(BaseModel):
        name: str
        cwd: str
        cmd: str

    UI_FILE = Path(__file__).resolve().with_name("panel.html")
    ui = {"m": None, "b": HTML.encode("utf-8")}
    ui["gz"] = gzip.compress(ui["b"], 6)

    def ui_get():
        # Агар panel.html (бо ҳамин версия) дар паҳлӯи panel.py бошад — аз он истифода мешавад (бе restart)
        try:
            m = UI_FILE.stat().st_mtime
            if m != ui["m"]:
                ui["m"] = m
                raw = UI_FILE.read_text("utf-8")
                ui["b"] = raw.encode("utf-8") if (UI_MARK in raw and len(raw) > 2000) else HTML.encode("utf-8")
                ui["gz"] = gzip.compress(ui["b"], 6)
        except FileNotFoundError:
            if ui["m"] is not None:
                ui["m"] = None
                ui["b"] = HTML.encode("utf-8")
                ui["gz"] = gzip.compress(ui["b"], 6)
        except Exception:
            pass
        return ui

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request):
        u = ui_get()
        h = {"Cache-Control": "no-store", "Vary": "Accept-Encoding",
             "X-Content-Type-Options": "nosniff", "Referrer-Policy": "same-origin"}
        if "gzip" in request.headers.get("accept-encoding", ""):
            h["Content-Encoding"] = "gzip"
            return Response(u["gz"], media_type="text/html; charset=utf-8", headers=h)
        return Response(u["b"], media_type="text/html; charset=utf-8", headers=h)

    @app.post("/api/login")
    def login(body: Login, request: Request, response: Response):
        ip = client_ip(request)
        n, until = fails.get(ip, (0, 0))
        if until > time.time():
            raise HTTPException(429, "e:too_many")
        cfg = load_cfg()

        def bad(code):
            nonlocal n
            n += 1
            fails[ip] = (n, time.time() + 300 if n >= 5 else 0)
            audit("anon", "login failed", code, False, ip)
            time.sleep(1)
            raise HTTPException(401, code)

        if not hmac.compare_digest(hash_pw(body.password, bytes.fromhex(cfg["salt"])), cfg["hash"]):
            bad("e:bad_pw")
        t2 = cfg.get("totp")
        if t2:
            code = (body.code or "").strip()
            if not code:
                raise HTTPException(401, "e:need_2fa")
            c = totp_check(t2["secret"], code, t2.get("last", 0))
            if c:
                mutate(lambda x: x["totp"].update(last=c))
            else:
                h = rec_hash(code)
                if h in t2.get("recovery", []):
                    mutate(lambda x: x["totp"].update(recovery=[r for r in x["totp"].get("recovery", []) if r != h]))
                else:
                    bad("e:bad_2fa")
        fails.pop(ip, None)
        audit("panel", "login", "2FA" if t2 else "", True, ip)
        secure = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
        response.set_cookie("tok", make_tok(), max_age=TOKEN_TTL, httponly=True,
                            samesite="strict", secure=secure)
        return {"ok": True}

    @app.post("/api/logout")
    def logout(response: Response):
        response.delete_cookie("tok")
        return {"ok": True}

    @api.get("/me")
    def me():
        c = load_cfg()
        return {"root": str(ROOT), "user": getpass.getuser(), "version": VERSION,
                "host": socket.gethostname(), "python": sys.version.split()[0], "os": platform.platform(),
                "public_ip": os.environ.get("PANEL_PUBLIC_IP", "") or c.get("public_ip", ""), "panel_url": panel_url(),
                "totp": bool(c.get("totp")), "no_exec": NO_EXEC, "root": str(ROOT), "euid": os.geteuid()}

    class PwBody(BaseModel):
        old: str
        new: str

    @api.post("/password")
    def change_pw(b: PwBody, request: Request, response: Response):
        cfg = load_cfg()
        if not hmac.compare_digest(hash_pw(b.old, bytes.fromhex(cfg["salt"])), cfg["hash"]):
            raise HTTPException(403, "e:bad_old_pw")
        if len(b.new) < 10:
            raise HTTPException(400, "e:pw_short")
        salt = secrets.token_bytes(16)
        mutate(lambda c: c.update(salt=salt.hex(), hash=hash_pw(b.new, salt), secret=secrets.token_hex(32)))
        secure = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
        response.set_cookie("tok", make_tok(), max_age=TOKEN_TTL, httponly=True, samesite="strict", secure=secure)
        return {"ok": True}

    # ── статистика
    @api.get("/stats")
    def stats():
        vm, du = psutil.virtual_memory(), shutil.disk_usage(ROOT)
        pc = SAMPLE["percpu"] or [0.0]
        out = {
            "cpu": SAMPLE["cpu"], "percpu": pc, "cores": psutil.cpu_count() or len(pc),
            "ram": vm.percent, "ram_used": vm.used, "ram_total": vm.total,
            "disk": round(du.used / du.total * 100, 1), "disk_used": du.used, "disk_total": du.total,
            "uptime": int(time.time() - psutil.boot_time()), "ts": time.time(),
        }
        if time.time() - SAMPLE["extra_t"] > 5:
            ex = {}
            try:
                sm = psutil.swap_memory()
                ex.update(swap=sm.percent, swap_used=sm.used, swap_total=sm.total)
            except Exception:
                pass
            try:
                ex["load"] = [round(x, 2) for x in os.getloadavg()]
            except Exception:
                pass
            try:
                ex["procs"] = len(psutil.pids())
            except Exception:
                pass
            try:
                f = psutil.cpu_freq()
                if f:
                    ex["freq"] = round(f.current)
            except Exception:
                pass
            try:
                tt = [x.current for v in psutil.sensors_temperatures().values() for x in v if x.current]
                if tt:
                    ex["temp"] = round(max(tt))
            except Exception:
                pass
            SAMPLE["extra"], SAMPLE["extra_t"] = ex, time.time()
        out.update(SAMPLE["extra"])
        try:
            n = psutil.net_io_counters()
            out["net"] = {"rx": n.bytes_recv, "tx": n.bytes_sent}
        except Exception:
            out["net"] = {"rx": 0, "tx": 0}
        return out

    # ── интернет: ҳолат ва пинг (дар паси парда ҳар 8 сония нав мешавад)
    @api.get("/internet")
    def internet():
        v = SAMPLE["inet"]
        if v.get("online") is None:
            v = SAMPLE["inet"] = _inet_check()
        return v

    # ── санҷиши суръати интернети сервер (дар сервер, на дар браузер)
    spd_lock = threading.Lock()

    @api.post("/speedtest")
    def speedtest():
        if not spd_lock.acquire(blocking=False):
            raise HTTPException(409, "e:speed_busy")
        got, t0 = 0, time.time()
        try:
            req = urllib.request.Request("https://speed.cloudflare.com/__down?bytes=25000000",
                                         headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=8) as r:
                while time.time() - t0 < 6:
                    b = r.read(65536)
                    if not b:
                        break
                    got += len(b)
        except Exception:
            pass
        finally:
            spd_lock.release()
        dt = max(time.time() - t0, 0.001)
        if got < 50_000:
            raise HTTPException(502, "e:speed_fail")
        return {"mbps": round(got * 8 / dt / 1e6, 1), "bytes": got, "secs": round(dt, 2)}

    # ── файлҳо
    # ───────── Google Drive ─────────
    class DriveCfgBody(BaseModel):
        client_id: Optional[str] = None
        client_secret: Optional[str] = None
        enabled: Optional[bool] = None
        hour: Optional[int] = None
        minute: Optional[int] = None
        keep: Optional[int] = None
        max_mb: Optional[int] = None
        mirror_delete: Optional[bool] = None
        folder_name: Optional[str] = None
        excludes: Optional[list] = None

    class DriveSrcBody(BaseModel):
        path: str = ""
        add: bool = True

    def drive_err(e: "DriveError"):
        dlog(f"api: {e.code} {e.msg}")
        code = {"drive_cfg": 400, "drive_conn": 400, "drive_auth": 400}.get(e.code, 502)
        raise HTTPException(code, "e:" + e.code)

    @api.get("/drive/status")
    def drive_status():
        cfg, st = drive_cfg(), drive_state()
        files = st.get("files", {})
        R = {k: DRIVE_RUN[k] for k in ("running", "done", "total", "cur", "started", "up", "skip", "err", "trigger")}
        return {
            "client_id": cfg["client_id"], "has_secret": bool(cfg["client_secret"]),
            "connected": bool(cfg["refresh_token"]), "email": cfg["email"], "enabled": cfg["enabled"],
            "hour": cfg["hour"], "minute": cfg["minute"], "keep": cfg["keep"], "max_mb": cfg["max_mb"],
            "mirror_delete": cfg["mirror_delete"], "folder_name": cfg["folder_name"],
            "excludes": cfg["excludes"], "sources": cfg["sources"],
            "run": R, "last": st.get("last"), "hist": st.get("hist", [])[-10:][::-1],
            "tracked": len(files), "tracked_bytes": sum(int(v.get("size", 0)) for v in files.values()),
            "next": drive_next_run(cfg, st) if cfg["enabled"] and cfg["refresh_token"] and cfg["sources"] else 0,
            "now": int(time.time()), "tz": time.strftime("%Z") or "",
        }

    @api.post("/drive/config")
    def drive_config(b: DriveCfgBody, request: Request):
        upd = {}
        if b.client_id is not None:
            v = b.client_id.strip()
            if len(v) > 200 or re.search(r"\s", v):
                raise HTTPException(400, "e:drive_bad")
            upd["client_id"] = v
        if b.client_secret:
            v = b.client_secret.strip()
            if len(v) > 120 or re.search(r"\s", v):
                raise HTTPException(400, "e:drive_bad")
            upd["client_secret"] = v
        if b.enabled is not None:
            upd["enabled"] = bool(b.enabled)
        if b.mirror_delete is not None:
            upd["mirror_delete"] = bool(b.mirror_delete)
        for k, lo, hi in (("hour", 0, 23), ("minute", 0, 59), ("keep", 1, 10), ("max_mb", 1, 5000)):
            v = getattr(b, k)
            if v is not None:
                if not lo <= int(v) <= hi:
                    raise HTTPException(400, "e:drive_bad")
                upd[k] = int(v)
        if b.folder_name is not None:
            v = b.folder_name.strip()
            if len(v) > 80 or re.search(r"[/\\\x00-\x1f]", v):
                raise HTTPException(400, "e:drive_bad")
            upd["folder_name"] = v
            upd["folder_id"] = ""
        if b.excludes is not None:
            ex = [str(x).strip() for x in b.excludes if str(x).strip()]
            if len(ex) > 50 or any(len(x) > 100 or re.search(r"[\x00-\x1f]", x) for x in ex):
                raise HTTPException(400, "e:drive_bad")
            upd["excludes"] = ex
        if upd:
            drive_cfg_set(**upd)
        note(request, "drive config: " + ",".join(k for k in upd if k != "client_secret"))
        return {"ok": True}

    @api.post("/drive/sources")
    def drive_sources(b: DriveSrcBody, request: Request):
        full = safe(b.path)
        rel = "" if full == ROOT else str(full.relative_to(ROOT))
        if any(full == sd or sd in full.parents for sd in drive_secret_dirs()) or any(x in DRIVE_NEVER for x in full.parts):
            raise HTTPException(400, "e:drive_secret")
        if b.add and not full.exists():
            raise HTTPException(404, "e:drive_src")

        def f(c):
            g = c.setdefault("gdrive", {})
            src = [s for s in g.get("sources", []) if s.get("path") != rel]
            if b.add:
                src.append({"path": rel})
            g["sources"] = src
        mutate(f)
        note(request, ("add " if b.add else "remove ") + (rel or "/"))
        return {"ok": True, "sources": drive_cfg()["sources"]}

    @api.post("/drive/connect/start")
    def drive_connect_start(request: Request):
        try:
            r = drive_dev_start(drive_cfg())
        except DriveError as e:
            drive_err(e)
        note(request, "drive connect")
        return r

    @api.get("/drive/connect/poll")
    def drive_connect_poll():
        return drive_dev_poll()

    @api.post("/drive/disconnect")
    def drive_disconnect(request: Request):
        cfg = drive_cfg()
        if cfg["refresh_token"]:
            try:
                _form("https://oauth2.googleapis.com/revoke", {"token": cfg["refresh_token"]})
            except Exception:  # noqa: BLE001
                pass
        drive_cfg_set(refresh_token="", email="", folder_id="", enabled=False)
        _g_tok.update(v="", exp=0.0)
        drive_state_save({"files": {}, "dirs": {}, "hist": []})
        note(request, "drive disconnect")
        return {"ok": True}

    @api.post("/drive/run")
    def drive_run(request: Request):
        cfg = drive_cfg()
        if not cfg["refresh_token"]:
            raise HTTPException(400, "e:drive_conn")
        if not cfg["sources"]:
            raise HTTPException(400, "e:drive_nosrc")
        if DRIVE_RUN["running"]:
            raise HTTPException(409, "e:drive_run")
        threading.Thread(target=drive_sync, args=("manual", "panel"), daemon=True).start()
        for _ in range(20):
            if DRIVE_RUN["running"]:
                break
            time.sleep(0.05)
        note(request, "drive run")
        return {"ok": True}

    @api.post("/drive/cancel")
    def drive_cancel():
        DRIVE_RUN["cancel"] = True
        return {"ok": True}

    @api.get("/drive/log")
    def drive_log(lines: int = 150):
        try:
            txt = DRIVE_LOG.read_text("utf-8", "replace").splitlines()[-max(1, min(lines, 500)):]
        except OSError:
            txt = []
        return {"log": "\n".join(txt)}

    @api.get("/ls")
    def ls(path: str = ""):
        d = safe(path)
        if not d.is_dir():
            raise HTTPException(400, "e:not_dir")
        items = []
        for e in d.iterdir():
            try:
                st = e.stat()
                items.append({"name": e.name, "dir": e.is_dir(), "size": st.st_size, "mtime": int(st.st_mtime)})
            except OSError:
                pass
        items.sort(key=lambda x: x["name"].lower())
        rel = "" if d == ROOT else str(d.relative_to(ROOT))
        return {"path": rel, "items": items}

    @api.get("/read")
    def read(path: str):
        f = safe(path)
        if not f.is_file():
            raise HTTPException(404, "e:no_file")
        if f.stat().st_size > 2_000_000:
            raise HTTPException(413, "e:too_big_2")
        try:
            return {"content": f.read_text(encoding="utf-8")}
        except UnicodeDecodeError:
            raise HTTPException(415, "e:not_text")

    @api.post("/write")
    def write(b: WriteBody):
        f = safe(b.path)
        if f.is_dir():
            raise HTTPException(400, "e:is_dir")
        f.write_text(b.content, encoding="utf-8")
        return {"ok": True}

    @api.post("/mkdir")
    def mkdir(b: PathBody):
        safe(b.path).mkdir(parents=True, exist_ok=False)
        return {"ok": True}

    @api.post("/rename")
    def rename(b: RenameBody):
        src = safe(b.path)
        if "/" in b.new or b.new in ("", ".", ".."):
            raise HTTPException(400, "e:bad_name")
        dst = safe(str(src.parent.relative_to(ROOT) / b.new))
        if dst.exists():
            raise HTTPException(409, "e:exists")
        src.rename(dst)
        return {"ok": True}

    @api.post("/delete")
    def delete(b: PathBody):
        f = safe(b.path)
        if f == ROOT:
            raise HTTPException(403, "e:no_root_del")
        shutil.rmtree(f) if f.is_dir() and not f.is_symlink() else f.unlink()
        return {"ok": True}

    @api.post("/unzip")
    def unzip(b: PathBody):
        f = safe(b.path)
        if not f.is_file() or not zipfile.is_zipfile(f):
            raise HTTPException(400, "e:not_zip")
        with zipfile.ZipFile(f) as z:
            z.extractall(f.parent)
        return {"ok": True}

    class MoveBody(BaseModel):
        path: str
        dest: str

    def _transfer(b: MoveBody, move: bool):
        src, d = safe(b.path), safe(b.dest)
        if src == ROOT:
            raise HTTPException(403, "e:no_root_del")
        if not src.exists():
            raise HTTPException(404, "e:no_file")
        if not d.is_dir():
            raise HTTPException(400, "e:not_dir")
        dst = d / src.name
        if dst.exists():
            raise HTTPException(409, "e:exists")
        if src.is_dir() and (d == src or src in d.parents):
            raise HTTPException(400, "e:move_inside")
        if move:
            shutil.move(str(src), str(dst))
        elif src.is_dir():
            shutil.copytree(src, dst, symlinks=True)
        else:
            shutil.copy2(src, dst)
        return {"ok": True}

    @api.post("/move")
    def move(b: MoveBody):
        return _transfer(b, True)

    @api.post("/copy")
    def copy_(b: MoveBody):
        return _transfer(b, False)

    @api.put("/upload")
    async def upload(request: Request, path: str, name: str):
        d = safe(path)
        fname = Path(name).name
        if not d.is_dir() or not fname:
            raise HTTPException(400, "e:bad_path")
        size, limit = 0, 200 * 1024 * 1024
        with open(d / fname, "wb") as f:
            async for chunk in request.stream():
                size += len(chunk)
                if size > limit:
                    f.close()
                    (d / fname).unlink(missing_ok=True)
                    raise HTTPException(413, "e:too_big_200")
                f.write(chunk)
        return {"ok": True}

    @api.get("/download")
    def download(path: str):
        f = safe(path)
        if not f.is_file():
            raise HTTPException(404, "e:no_file")
        return FileResponse(f, filename=f.name)

    # ── Cyber Academy external service health (systemd + Telegram + HTTPS)
    @api.get("/learn/status")
    def learn_status():
        cfg_path = Path("/root/Learn/learn.txt")
        cfg = {}
        try:
            for line in cfg_path.read_text(encoding="utf-8").splitlines():
                if line.strip() and not line.lstrip().startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    cfg[k.strip()] = v.strip()
        except Exception:
            pass

        def http_check(url, timeout=5):
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "DefeQov-Panel-Health/1.0"})
                with urllib.request.urlopen(req, timeout=timeout) as response:
                    return {"ok": 200 <= response.status < 400, "code": response.status}
            except urllib.error.HTTPError as exc:
                return {"ok": False, "code": exc.code}
            except Exception as exc:
                return {"ok": False, "error": type(exc).__name__}

        try:
            svc = subprocess.run(["systemctl", "is-active", "learn.service"],
                                 capture_output=True, text=True, timeout=4).stdout.strip()
        except Exception:
            svc = "unknown"

        tg = {"ok": False, "error": "token_missing"}
        token = cfg.get("BOT_TOKEN", "")
        if token and ":" in token:
            try:
                req = urllib.request.Request(
                    "https://api.telegram.org/bot" + token + "/getMe",
                    headers={"User-Agent": "DefeQov-Panel-Health/1.0"})
                with urllib.request.urlopen(req, timeout=6) as response:
                    payload = json.loads(response.read(65536))
                if payload.get("ok"):
                    tg = {"ok": True, "username": payload.get("result", {}).get("username", "")}
                else:
                    tg = {"ok": False, "error": "telegram_api_rejected_token"}
            except urllib.error.HTTPError as exc:
                tg = {"ok": False, "error": "telegram_http_" + str(exc.code)}
            except Exception as exc:
                tg = {"ok": False, "error": type(exc).__name__}

        local = http_check("http://127.0.0.1:5000/api/lessons")
        public = http_check("https://learn.defeqov.duckdns.org/api/lessons", timeout=8)
        try:
            req = urllib.request.Request("https://learn.defeqov.duckdns.org/", method="HEAD",
                                         headers={"User-Agent": "DefeQov-Panel-Health/1.0"})
            with urllib.request.urlopen(req, timeout=8) as response:
                public["home_code"] = response.status
        except Exception:
            public["home_code"] = None

        errors = []
        try:
            raw = subprocess.run(["journalctl", "-u", "learn.service", "-n", "100", "--no-pager", "-o", "cat"],
                                 capture_output=True, text=True, timeout=5).stdout.splitlines()
            markers = ("traceback", "exception", "error:", "ptb хато", "failed to", "fatal")
            for line in raw:
                low = line.lower()
                if any(marker in low for marker in markers):
                    if token:
                        line = line.replace(token, "[TOKEN REDACTED]")
                    errors.append(line[:300])
            errors = errors[-8:]
        except Exception:
            errors = ["Could not read learn.service journal"]

        bot_ok = svc == "active" and tg.get("ok")
        web_ok = local.get("ok") and public.get("ok")
        return {
            "bot": {"status": "online" if bot_ok else ("partial" if svc == "active" else "offline"),
                    "service": svc, "telegram": tg, "username": tg.get("username", "")},
            "web": {"status": "online" if web_ok else ("partial" if local.get("ok") else "offline"),
                    "domain": "learn.defeqov.duckdns.org", "url": "https://learn.defeqov.duckdns.org",
                    "local": local, "public": public},
            "errors": errors, "checked_at": int(time.time())
        }

    # ── ботҳо
    @api.get("/bots")
    def bots():
        return [{**b, "running": is_alive(b["name"])} for b in load_cfg()["bots"]]

    @api.post("/bots")
    def bot_add(b: BotBody):
        if not NAME_RE.match(b.name) or b.name.startswith("web_"):
            raise HTTPException(400, "e:bot_name")
        if not b.cmd.strip():
            raise HTTPException(400, "e:cmd_empty")
        if not safe(b.cwd).is_dir():
            raise HTTPException(400, "e:no_folder")
        cwd = str(safe(b.cwd))

        def f(c):
            if any(x["name"] == b.name for x in c["bots"]):
                raise HTTPException(409, "e:bot_exists")
            c["bots"].append({"name": b.name, "cwd": cwd, "cmd": b.cmd, "auto": True, "run": False})

        mutate(f)
        return {"ok": True}

    @api.post("/bots/{name}/{action}")
    def bot_action(name: str, action: str):
        find_bot(name)

        def setf(**kw):
            def f(c):
                for x in c["bots"]:
                    if x["name"] == name:
                        x.update(kw)
            mutate(f)

        if action == "start":
            setf(run=True)
            bot_start(find_bot(name))
        elif action == "stop":
            setf(run=False)
            bot_stop(name)
        elif action == "restart":
            setf(run=True)
            bot_stop(name)
            bot_start(find_bot(name))
        elif action == "auto_on":
            setf(auto=True, run=True)
            bot_start(find_bot(name))
        elif action == "auto_off":
            setf(auto=False)
        elif action == "delete":
            setf(run=False, auto=False)
            bot_stop(name)
            mutate(lambda c: c.update(bots=[x for x in c["bots"] if x["name"] != name]))
        else:
            raise HTTPException(400, "e:bad_action")
        return {"ok": True}

    @api.post("/bots_edit/{name}")
    def bot_edit(name: str, b: BotBody):
        find_bot(name)
        if not b.cmd.strip():
            raise HTTPException(400, "e:cmd_empty")
        if not safe(b.cwd).is_dir():
            raise HTTPException(400, "e:no_folder")
        cwd, cmd = str(safe(b.cwd)), b.cmd.strip()

        def f(c):
            for x in c["bots"]:
                if x["name"] == name:
                    x["cwd"], x["cmd"] = cwd, cmd

        mutate(f)
        return {"ok": True}

    @api.get("/bots/{name}/log")
    def bot_log(name: str, lines: int = 200):
        find_bot(name)
        f = LOG_DIR / f"{name}.log"
        if not f.exists():
            return {"log": ""}
        with open(f, "rb") as fh:
            fh.seek(0, 2)
            fh.seek(max(0, fh.tell() - 65536))
            data = fh.read().decode("utf-8", "replace")
        return {"log": "\n".join(data.splitlines()[-min(lines, 1000):])}

    # ── Web apps
    class WebBody(BaseModel):
        name: str = ""
        domain: str = ""
        kind: str = "proxy"
        src: str = ""
        module: str = ""
        venv: str = ""
        cmd: str = ""
        port: int = 0
        base: str = ""
        env: str = ""
        extra_caddy: Optional[str] = None

    def parse_env(text: str) -> dict:
        out: dict = {}
        for line in (text or "").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            k, sep, v = line.partition("=")
            k, v = k.strip(), v.strip()
            if not sep or not ENV_RE.match(k) or len(out) >= 50 or len(v) > 2000:
                raise HTTPException(400, "e:bad_env")
            if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
                v = v[1:-1]
            out[k] = v
        return out

    class AuthBody(BaseModel):
        user: str
        password: str

    class StaticBody(BaseModel):
        url: str
        dir: str

    def find_web(cfg, name):
        for w in cfg.get("webs", []):
            if w["name"] == name:
                return w
        raise HTTPException(404, "e:no_web")

    def clean_web(b: WebBody, cfg, old=None):
        w = dict(old) if old else {"statics": [], "auth": None, "enabled": True}
        others = [x for x in cfg.get("webs", []) if not old or x["name"] != old["name"]]
        if old is None:
            if not NAME_RE.match(b.name):
                raise HTTPException(400, "e:web_name")
            if any(x["name"] == b.name for x in cfg.get("webs", [])):
                raise HTTPException(409, "e:web_exists")
            if b.kind not in ("proxy", "wsgi", "asgi", "custom", "static"):
                raise HTTPException(400, "e:bad_kind")
            w["name"], w["kind"] = b.name, b.kind
        kind = w["kind"]
        dom = b.domain.strip().lower()
        if not dom and old is None:
            base = base_domain()
            if not base:
                raise HTTPException(400, "e:no_ip")
            dom = f"{w['name'].replace('_', '-').lower()}.{base}"
        if not DOMAIN_RE.match(dom):
            raise HTTPException(400, "e:bad_domain")
        if any(x["domain"] == dom for x in others):
            raise HTTPException(409, "e:domain_used")
        w["domain"] = dom
        if kind != "proxy":
            src = b.src.strip().strip("/")
            if not src or not safe(src).is_dir():
                raise HTTPException(400, "e:no_src")
            w["src"] = src
        if kind in ("wsgi", "asgi"):
            if not MODULE_RE.match(b.module.strip()):
                raise HTTPException(400, "e:bad_module")
            w["module"] = b.module.strip()
        if kind == "custom":
            if not b.cmd.strip() or len(b.cmd) > 500:
                raise HTTPException(400, "e:cmd_needed")
            w["cmd"] = b.cmd.strip()
        v = b.venv.strip().strip("/") if kind in ("wsgi", "asgi") else ""
        if v and not PATH_RE.match(v):
            raise HTTPException(400, "e:bad_venv")
        w["venv"] = v
        w["env"] = parse_env(b.env) if kind in PROC_KINDS else {}
        used = {x.get("port") for x in others}
        port = b.port
        if kind == "proxy":
            if not 1 <= port <= 65535:
                raise HTTPException(400, "e:port_needed")
        elif kind in PROC_KINDS:
            if port:
                if not 1024 <= port <= 65535 or port in used:
                    raise HTTPException(400, "e:port_bad")
            else:
                port = (old or {}).get("port") or free_port(used)
        else:
            port = 0
        w["port"] = port
        if b.extra_caddy is not None:
            try:
                ex = clean_extra_caddy(b.extra_caddy)
            except ValueError as e:
                raise HTTPException(400, str(e))
            if ex:
                w["extra_caddy"] = ex
            else:
                w.pop("extra_caddy", None)
        return w

    def commit(cfg, snap):
        save_cfg(cfg)
        err = sync_sites(cfg, snap)
        if err:
            save_cfg(snap)
            raise HTTPException(400, err)

    def web_launch(w):
        if w.get("enabled", True) and w["kind"] in PROC_KINDS:
            bot_stop("web_" + w["name"])
            bot_start(web_proc(w))

    @api.get("/webs")
    def webs_list(dns: int = 0):
        out = []
        for w in load_cfg().get("webs", []):
            if not w.get("enabled", True):
                run = False
            elif w["kind"] == "static":
                run = True
            elif w["kind"] == "proxy":
                run = port_open(w["port"])
            else:
                run = is_alive("web_" + w["name"]) and port_open(w["port"])
            out.append({**w, "running": run, "building": w["name"] in BUILDING,
                        "dns": dns_state(w["domain"]) if dns else "",
                        "git": bool(w.get("src")) and (ROOT / w["src"] / ".git").exists(), "hook": w.get("hook", ""),
                        "auth": {"user": w["auth"]["user"]} if w.get("auth") else None})
        return out

    @api.get("/webs/status")
    def webs_status():
        s = caddy_status()
        s["base_domain"] = load_cfg().get("base_domain", "")
        s["base"] = base_domain()
        s["public_ip"] = public_ip()
        s["panel_url"] = panel_url()
        s["setup_cmd"] = f"{sys.executable} {os.path.abspath(__file__)} caddy-setup"
        return s

    @api.post("/webs")
    def web_add(b: WebBody):
        cfg = load_cfg()
        snap = copy.deepcopy(cfg)
        w = clean_web(b, cfg)
        cfg.setdefault("webs", []).append(w)
        commit(cfg, snap)
        if w["kind"] in ("wsgi", "asgi") and tool_missing(w):
            start_build(w["name"])
        else:
            web_launch(w)
        return {"ok": True}

    @api.post("/webs/{name}/save")
    def web_save(name: str, b: WebBody):
        cfg = load_cfg()
        snap = copy.deepcopy(cfg)
        old = find_web(cfg, name)
        w = clean_web(b, cfg, old)
        cfg["webs"] = [w if x["name"] == name else x for x in cfg["webs"]]
        commit(cfg, snap)
        web_launch(w)
        return {"ok": True}

    @api.post("/webs/{name}/auth")
    def web_auth(name: str, b: AuthBody):
        if not USER_RE.match(b.user) or len(b.password) < 6:
            raise HTTPException(400, "e:bad_auth")
        r = subprocess.run(["caddy", "hash-password", "--plaintext", b.password],
                           capture_output=True, text=True, timeout=30)
        if r.returncode != 0 or not r.stdout.strip():
            raise HTTPException(500, "e:hash_fail")
        cfg = load_cfg()
        snap = copy.deepcopy(cfg)
        find_web(cfg, name)["auth"] = {"user": b.user, "hash": r.stdout.strip()}
        commit(cfg, snap)
        return {"ok": True}

    @api.post("/webs/{name}/static")
    def web_static_add(name: str, b: StaticBody):
        if not URL_RE.match(b.url):
            raise HTTPException(400, "e:bad_url")
        d = b.dir.strip().strip("/")
        if not d or not safe(d).is_dir():
            raise HTTPException(400, "e:no_folder")
        url = "/" + b.url.strip("/")
        cfg = load_cfg()
        snap = copy.deepcopy(cfg)
        w = find_web(cfg, name)
        w["statics"] = [x for x in w.get("statics", []) if x["url"] != url] + [{"url": url, "dir": d}]
        commit(cfg, snap)
        return {"ok": True}

    @api.post("/webs/{name}/static_del")
    def web_static_del(name: str, b: StaticBody):
        cfg = load_cfg()
        snap = copy.deepcopy(cfg)
        w = find_web(cfg, name)
        w["statics"] = [x for x in w.get("statics", []) if x["url"] != b.url]
        commit(cfg, snap)
        return {"ok": True}

    @api.post("/webs/{name}/do/{action}")
    def web_action(name: str, action: str):
        cfg = load_cfg()
        snap = copy.deepcopy(cfg)
        w = find_web(cfg, name)
        if action == "reload":
            if name in BUILDING:
                raise HTTPException(409, "e:busy")
            commit(cfg, snap)
            web_launch(w)
        elif action in ("enable", "disable"):
            w["enabled"] = action == "enable"
            commit(cfg, snap)
            if w["enabled"]:
                web_launch(w)
            else:
                bot_stop("web_" + name)
        elif action == "delete":
            cfg["webs"] = [x for x in cfg["webs"] if x["name"] != name]
            commit(cfg, snap)
            bot_stop("web_" + name)
        elif action == "auth_off":
            w["auth"] = None
            commit(cfg, snap)
        else:
            raise HTTPException(400, "e:bad_action")
        return {"ok": True}

    @api.get("/webs/{name}/log")
    def web_log(name: str, lines: int = 200):
        find_web(load_cfg(), name)
        f = LOG_DIR / f"web_{name}.log"
        if not f.exists():
            return {"log": ""}
        with open(f, "rb") as fh:
            fh.seek(0, 2)
            fh.seek(max(0, fh.tell() - 65536))
            data = fh.read().decode("utf-8", "replace")
        return {"log": "\n".join(data.splitlines()[-min(lines, 1000):])}

    @api.post("/webs/{name}/build")
    def web_build(name: str):
        w = find_web(load_cfg(), name)
        if w["kind"] not in ("wsgi", "asgi"):
            raise HTTPException(400, "e:bad_action")
        if not start_build(name):
            raise HTTPException(409, "e:busy")
        return {"ok": True}

    class SettingsBody(BaseModel):
        base_domain: str = ""

    @api.post("/webs_settings")
    def webs_settings(b: SettingsBody):
        d = b.base_domain.strip().lower()
        if d and not DOMAIN_RE.match(d):
            raise HTTPException(400, "e:bad_domain")
        mutate(lambda c: c.update(base_domain=d))
        return {"ok": True}

    # ── шабака / портҳо
    @api.get("/net")
    def net(refresh: int = 0):
        if refresh:
            ip_reset()
        cfg = load_cfg()
        apps = [{"name": w["name"], "domain": w["domain"], "kind": w["kind"], "port": w.get("port", 0),
                 "enabled": w.get("enabled", True),
                 "listening": port_open(w["port"]) if w.get("port") else None} for w in cfg.get("webs", [])]
        mine = {a["port"]: a["name"] for a in apps if a["port"]}
        listen, seen = [], set()
        try:
            for c in psutil.net_connections(kind="inet"):
                if c.status != psutil.CONN_LISTEN or not c.laddr:
                    continue
                key = (c.laddr.ip, c.laddr.port)
                if key in seen:
                    continue
                seen.add(key)
                pn = ""
                if c.pid:
                    try:
                        pn = psutil.Process(c.pid).name()
                    except Exception:
                        pass
                listen.append({"addr": c.laddr.ip, "port": c.laddr.port, "proc": pn, "app": mine.get(c.laddr.port, "")})
        except Exception:
            pass
        listen.sort(key=lambda x: (x["port"], x["addr"]))
        return {"ip": public_ip(), "auto_base": auto_base(), "base_domain": cfg.get("base_domain", ""),
                "base": base_domain(), "panel_url": panel_url(), "caddy": caddy_status(),
                "apps": apps, "listen": listen[:300]}

    # ── консолҳо
    class ConBody(BaseModel):
        kind: str = "bash"
        cwd: str = ""

    def con_new(kind: str, cwd: str) -> Console:
        if kind not in ("bash", "python"):
            raise HTTPException(400, "e:bad_kind")
        d = safe(cwd)
        if not d.is_dir():
            raise HTTPException(400, "e:not_dir")
        with CON_LOCK:
            if sum(1 for c in CONSOLES.values() if c.alive) >= MAX_CONSOLES:
                raise HTTPException(409, "e:too_many_consoles")
            cid = secrets.token_hex(4)
            c = Console(cid, kind, d)
            CONSOLES[cid] = c
        return c

    @api.get("/consoles")
    def con_list():
        with CON_LOCK:
            for k in [k for k, c in CONSOLES.items() if not c.alive and time.time() - c.ended > 3600]:
                CONSOLES.pop(k, None)
            items = sorted(CONSOLES.values(), key=lambda c: c.created)
        return [c.info() for c in items]

    @api.post("/consoles")
    def con_create(b: ConBody):
        return con_new(b.kind, b.cwd).info()

    @api.post("/consoles/{cid}/{action}")
    def con_action(cid: str, action: str):
        with CON_LOCK:
            c = CONSOLES.get(cid)
            if not c:
                raise HTTPException(404, "e:no_console")
            if action in ("rec_on", "rec_off"):
                if action == "rec_on" and c.rec is None:
                    c.rec = Recorder(cid)
                    audit("panel", "console recording on", cid, True)
                elif action == "rec_off":
                    c.rec = None
                return c.info()
            if action not in ("close", "restart"):
                raise HTTPException(400, "e:bad_action")
            CONSOLES.pop(cid, None)
        c.kill()
        if action == "restart":
            return con_new(c.kind, c.cwd_rel).info()
        return {"ok": True}

    # ═════════════════ v5: системаи VPS, амният, AI ═════════════════
    UFW = shutil.which("ufw") or ("/usr/sbin/ufw" if os.path.exists("/usr/sbin/ufw") else "")
    HOMEP = Path.home()
    ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]")

    def herr(code: int, msg: str):
        raise HTTPException(code, msg)

    def note(request: Request, text: str):
        request.state.note = short(text, 300)

    # ── раванҳо (htop)
    @api.get("/procs")
    def procs_list(sort: str = "cpu", q: str = "", limit: int = 250):
        return {"items": list_procs(sort if sort in ("cpu", "mem") else "cpu", q[:60], limit),
                "total": len(PROC_CACHE), "me": os.getpid()}

    class KillBody(BaseModel):
        sig: str = "TERM"

    @api.post("/procs/{pid}/kill")
    def proc_kill(pid: int, b: KillBody, request: Request):
        if b.sig not in ("TERM", "KILL"):
            herr(400, "e:bad_sig")
        if pid <= 1 or pid == os.getpid() or pid == os.getppid():
            herr(403, "e:kill_self")
        try:
            p = psutil.Process(pid)
            nm = p.name()
            note(request, f"{b.sig} {pid} {nm}")
            p.terminate() if b.sig == "TERM" else p.kill()
        except psutil.NoSuchProcess:
            herr(404, "e:no_proc")
        except psutil.AccessDenied:
            herr(403, "e:perm")
        return {"ok": True}

    # ── systemd
    def svc_unit(name: str) -> str:
        if not SVC_RE.match(name):
            herr(400, "e:svc_bad")
        return name if re.search(r"\.(service|socket|timer)$", name) else name + ".service"

    @api.get("/services")
    def svc_list():
        if not shutil.which("systemctl"):
            return {"available": False, "items": []}
        custom = load_cfg().get("services", [])
        names = DEFAULT_SERVICES + [c for c in custom if c not in DEFAULT_SERVICES]
        units = [svc_unit(n) for n in names]
        rc, out, err = run(["systemctl", "show", "--no-pager", "-p",
                            "Id,LoadState,ActiveState,SubState,UnitFileState,Description"] + units, 15)
        if rc != 0 and not out:
            return {"available": False, "items": [], "error": short(err)}
        items = []
        for blk in out.strip().split("\n\n"):
            d = dict(l.split("=", 1) for l in blk.splitlines() if "=" in l)
            if not d.get("Id"):
                continue
            n = d["Id"].removesuffix(".service")
            isc = n in custom
            if d.get("LoadState") != "loaded" and not isc:
                continue
            items.append({"name": n, "unit": d["Id"], "load": d.get("LoadState", ""), "active": d.get("ActiveState", ""),
                          "sub": d.get("SubState", ""), "enabled": d.get("UnitFileState", ""),
                          "desc": d.get("Description", ""), "custom": isc})
        return {"available": True, "items": items, "root": os.geteuid() == 0, "sudo": sudo_ok()}

    class SvcName(BaseModel):
        name: str

    @api.post("/services/add")
    def svc_add(b: SvcName):
        n = b.name.strip().removesuffix(".service")
        svc_unit(n)

        def f(c):
            s = c.setdefault("services", [])
            if n not in s and len(s) < 40:
                s.append(n)

        mutate(f)
        return {"ok": True}

    @api.post("/services/remove")
    def svc_remove(b: SvcName):
        n = b.name.strip()
        mutate(lambda c: c.update(services=[x for x in c.get("services", []) if x != n]))
        return {"ok": True}

    @api.post("/services/{name}/{action}")
    def svc_action(name: str, action: str, request: Request):
        if action not in ("start", "stop", "restart", "reload", "enable", "disable"):
            herr(400, "e:bad_action")
        unit = svc_unit(name)
        if not shutil.which("systemctl"):
            herr(400, "e:no_systemd")
        note(request, f"{action} {unit}")
        rc, out, err = run_priv(["systemctl", action, unit], 60)
        if rc != 0:
            herr(400, ("e:need_root|systemctl" if perm_err(err) else "e:svc_fail|" + short(err or out)))
        return {"ok": True}

    @api.get("/services/{name}/log")
    def svc_log(name: str, lines: int = 200):
        unit = svc_unit(name)
        if not shutil.which("journalctl"):
            herr(400, "e:no_systemd")
        rc, out, err = run_priv(["journalctl", "-u", unit, "--no-pager", "-n", str(max(10, min(lines, 1000))),
                                 "-o", "short-iso"], 20)
        if rc != 0 and not out:
            herr(400, ("e:need_root|journalctl" if perm_err(err) else "e:svc_fail|" + short(err)))
        return {"log": out[-60000:]}

    # ── Docker & Compose
    def docker_ok():
        if not shutil.which("docker"):
            return False
        return True

    @api.get("/docker")
    def docker_list():
        if not docker_ok():
            return {"available": False, "items": [], "projects": []}
        rc, out, err = run_priv(["docker", "ps", "-a", "--format", "{{json .}}"], 20)
        if rc != 0:
            return {"available": True, "items": [], "projects": [],
                    "error": ("e:need_root|docker" if perm_err(err) else "e:docker_fail|" + short(err))}
        items = []
        for line in out.splitlines():
            try:
                d = json.loads(line)
            except Exception:
                continue
            items.append({"id": d.get("ID", ""), "name": d.get("Names", ""), "image": d.get("Image", ""),
                          "status": d.get("Status", ""), "state": d.get("State", ""), "ports": d.get("Ports", "")})
        projects = []
        rc2, out2, _ = run_priv(["docker", "compose", "ls", "--all", "--format", "json"], 20)
        if rc2 == 0:
            try:
                for p in json.loads(out2 or "[]"):
                    projects.append({"name": p.get("Name", ""), "status": p.get("Status", ""),
                                     "files": p.get("ConfigFiles", "")})
            except Exception:
                pass
        return {"available": True, "items": items, "projects": projects}

    @api.post("/docker/{cid}/{action}")
    def docker_action(cid: str, action: str, request: Request):
        if not CID_RE.match(cid):
            herr(400, "e:svc_bad")
        if action not in ("start", "stop", "restart"):
            herr(400, "e:bad_action")
        if not docker_ok():
            herr(400, "e:no_docker")
        note(request, f"docker {action} {cid}")
        rc, out, err = run_priv(["docker", action, cid], 120)
        if rc != 0:
            herr(400, "e:docker_fail|" + short(err or out))
        return {"ok": True}

    @api.get("/docker/{cid}/log")
    def docker_log(cid: str, lines: int = 200):
        if not CID_RE.match(cid):
            herr(400, "e:svc_bad")
        rc, out, err = run_priv(["docker", "logs", "--tail", str(max(10, min(lines, 1000))), "--timestamps", cid], 20)
        if rc != 0:
            herr(400, "e:docker_fail|" + short(err))
        return {"log": (out + err)[-60000:]}

    def compose_base(project: str):
        rc, out, err = run_priv(["docker", "compose", "ls", "--all", "--format", "json"], 20)
        if rc != 0:
            herr(400, "e:docker_fail|" + short(err))
        for p in json.loads(out or "[]"):
            if p.get("Name") == project:
                files = [f for f in str(p.get("ConfigFiles", "")).split(",") if f.strip()]
                if not files:
                    break
                cmd = ["docker", "compose", "-p", project]
                for f in files:
                    cmd += ["-f", f.strip()]
                return cmd, str(Path(files[0].strip()).parent)
        herr(404, "e:no_project")

    @api.post("/compose/{project}/{action}")
    def compose_action(project: str, action: str, request: Request):
        if not CID_RE.match(project):
            herr(400, "e:svc_bad")
        base, cwd = compose_base(project)
        args = {"up": ["up", "-d"], "down": ["down"], "restart": ["restart"], "pull": ["pull"],
                "logs": ["logs", "--tail", "200", "--no-color"]}.get(action)
        if not args:
            herr(400, "e:bad_action")
        note(request, f"compose {action} {project}")
        rc, out, err = run_priv(base + args, 300, cwd=cwd)
        if rc != 0 and action != "logs":
            herr(400, "e:docker_fail|" + short(err or out))
        return {"ok": True, "out": short(out + err, 20000)}

    # ── cron
    @api.get("/cron")
    def cron_get():
        if not shutil.which("crontab"):
            return {"available": False, "items": []}
        rc, out, err = run(["crontab", "-l"], 10)
        if rc != 0:
            if "no crontab" in err.lower():
                out = ""
            else:
                return {"available": True, "items": [], "error": "e:cron_fail|" + short(err)}
        return {"available": True, "items": parse_cron(out), "raw": out}

    class CronBody(BaseModel):
        items: list = []
        raw: Optional[str] = None

    @api.post("/cron")
    def cron_save(b: CronBody, request: Request):
        if not shutil.which("crontab"):
            herr(400, "e:no_cron")
        if b.raw is not None:
            if "\x00" in b.raw or len(b.raw) > 100000:
                herr(400, "e:cron_bad")
            text = b.raw.replace("\r\n", "\n").rstrip("\n") + "\n"
        else:
            try:
                text = build_cron(b.items)
            except ValueError as e:
                herr(400, str(e))
        rc0, old, _ = run(["crontab", "-l"], 10)
        if rc0 == 0:
            try:
                CONF_DIR.mkdir(parents=True, exist_ok=True)
                (CONF_DIR / "crontab.bak").write_text(old)
            except OSError:
                pass
        rc, out, err = run(["crontab", "-"], 10, input=text)
        if rc != 0:
            herr(400, "e:cron_fail|" + short(err))
        note(request, f"crontab saved ({text.count(chr(10))} lines)")
        return {"ok": True}

    # ── UFW
    def ufw_run(args: list, timeout: int = 30):
        return run_priv([UFW] + args, timeout, prefer_sudo=True)

    def ssh_port() -> str:
        try:
            for ln in Path("/etc/ssh/sshd_config").read_text().splitlines():
                m = re.match(r"^\s*Port\s+(\d+)", ln)
                if m:
                    return m.group(1)
        except OSError:
            pass
        return "22"

    @api.get("/ufw")
    def ufw_get():
        if not UFW:
            return {"available": False}
        rc, out, err = ufw_run(["status", "numbered"])
        if rc != 0:
            return {"available": True, "active": False, "rules": [],
                    "error": ("e:need_root|ufw" if perm_err(err + out) else "e:ufw_fail|" + short(err or out))}
        d = parse_ufw(out)
        d.update(available=True, ssh=ssh_port())
        return d

    class UfwRule(BaseModel):
        action: str = "allow"
        port: str
        proto: str = "tcp"
        src: str = ""

    @api.post("/ufw/rule")
    def ufw_rule(b: UfwRule, request: Request):
        if not UFW:
            herr(400, "e:no_ufw")
        try:
            cmd = ufw_cmd(b.action, b.port.strip(), b.proto, b.src)
        except ValueError as e:
            herr(400, str(e))
        cmd[0] = UFW
        note(request, " ".join(["ufw"] + cmd[1:]))
        rc, out, err = run_priv(cmd, 30, prefer_sudo=True)
        if rc != 0:
            herr(400, ("e:need_root|ufw" if perm_err(err) else "e:ufw_fail|" + short(err or out)))
        return {"ok": True}

    class UfwDel(BaseModel):
        num: int

    @api.post("/ufw/delete")
    def ufw_delete(b: UfwDel, request: Request):
        if not UFW:
            herr(400, "e:no_ufw")
        if not 1 <= b.num <= 999:
            herr(400, "e:ufw_bad")
        note(request, f"ufw delete {b.num}")
        rc, out, err = ufw_run(["--force", "delete", str(b.num)])
        if rc != 0:
            herr(400, ("e:need_root|ufw" if perm_err(err) else "e:ufw_fail|" + short(err or out)))
        return {"ok": True}

    class UfwToggle(BaseModel):
        enable: bool
        force: bool = False

    @api.post("/ufw/toggle")
    def ufw_toggle(b: UfwToggle, request: Request):
        if not UFW:
            herr(400, "e:no_ufw")
        if b.enable and not b.force:
            rc, out, err = ufw_run(["show", "added"])
            sp = ssh_port()
            if rc == 0 and not re.search(rf"\b{sp}\b|OpenSSH", out):
                herr(409, f"e:ufw_ssh|{sp}")
        note(request, "ufw " + ("enable" if b.enable else "disable"))
        rc, out, err = ufw_run(["--force", "enable" if b.enable else "disable"])
        if rc != 0:
            herr(400, ("e:need_root|ufw" if perm_err(err) else "e:ufw_fail|" + short(err or out)))
        return {"ok": True}

    # ── SSH калидҳо
    SSH_FILE = HOMEP / ".ssh" / "authorized_keys"

    def ssh_read() -> str:
        try:
            return SSH_FILE.read_text("utf-8", "replace")
        except OSError:
            return ""

    def ssh_write(text: str):
        SSH_FILE.parent.mkdir(mode=0o700, exist_ok=True)
        tmp = SSH_FILE.with_suffix(".tmp")
        tmp.write_text(text, encoding="utf-8")
        os.chmod(tmp, 0o600)
        tmp.replace(SSH_FILE)

    @api.get("/ssh/keys")
    def ssh_keys():
        return {"items": [{k: v for k, v in x.items() if k != "blob"} for x in parse_ssh_keys(ssh_read())],
                "file": str(SSH_FILE)}

    class SshKey(BaseModel):
        key: str

    @api.post("/ssh/keys")
    def ssh_add(b: SshKey, request: Request):
        line = " ".join(b.key.strip().split())
        m = SSH_KEY_RE.match(line)
        if not m or not ssh_fp(m.group(2)):
            herr(400, "e:ssh_key")
        cur = ssh_read()
        if any(x["blob"] == m.group(2) for x in parse_ssh_keys(cur)):
            herr(409, "e:ssh_dup")
        ssh_write(cur.rstrip("\n") + ("\n" if cur.strip() else "") + line + "\n")
        note(request, f"ssh key added {ssh_fp(m.group(2))}")
        return {"ok": True}

    class SshDel(BaseModel):
        fp: str

    @api.post("/ssh/keys/delete")
    def ssh_del(b: SshDel, request: Request):
        lines = ssh_read().splitlines()
        hit = [x for x in parse_ssh_keys("\n".join(lines)) if x["fp"] and x["fp"] == b.fp]
        if not hit:
            herr(404, "e:no_key")
        drop = {x["line"] for x in hit}
        ssh_write("\n".join(l for i, l in enumerate(lines) if i not in drop).rstrip("\n") + "\n")
        note(request, f"ssh key removed {b.fp}")
        return {"ok": True}

    # ── 2FA (TOTP)
    class TotpBody(BaseModel):
        code: str = ""
        password: str = ""

    @api.get("/2fa")
    def tfa_state():
        t2 = load_cfg().get("totp")
        return {"enabled": bool(t2), "recovery_left": len((t2 or {}).get("recovery", []))}

    @api.post("/2fa/setup")
    def tfa_setup():
        if load_cfg().get("totp"):
            herr(409, "e:2fa_on")
        sec = totp_new()
        mutate(lambda c: c.update(totp_pending=sec))
        return {"secret": sec, "uri": totp_uri(sec, f"{getpass.getuser()}@{socket.gethostname()}")}

    @api.post("/2fa/enable")
    def tfa_enable(b: TotpBody, request: Request):
        sec = load_cfg().get("totp_pending")
        c = totp_check(sec, b.code) if sec else None
        if not c:
            herr(400, "e:bad_2fa")
        recs = [secrets.token_hex(4) + "-" + secrets.token_hex(4) for _ in range(8)]

        def f(cfg):
            cfg["totp"] = {"secret": sec, "last": c, "recovery": [rec_hash(r) for r in recs]}
            cfg.pop("totp_pending", None)

        mutate(f)
        note(request, "2FA enabled")
        return {"ok": True, "recovery": recs}

    @api.post("/2fa/disable")
    def tfa_disable(b: TotpBody, request: Request):
        cfg = load_cfg()
        t2 = cfg.get("totp")
        if not t2:
            return {"ok": True}
        if not hmac.compare_digest(hash_pw(b.password, bytes.fromhex(cfg["salt"])), cfg["hash"]):
            herr(403, "e:bad_old_pw")
        if not totp_check(t2["secret"], b.code, t2.get("last", 0)) and rec_hash(b.code) not in t2.get("recovery", []):
            herr(400, "e:bad_2fa")
        mutate(lambda c: (c.pop("totp", None), c.pop("totp_pending", None)))
        note(request, "2FA disabled")
        return {"ok": True}

    # ── токенҳои AI / API
    class TokBody(BaseModel):
        name: str
        scope: str = "read"

    def tok_public(t: dict) -> dict:
        seen = TOKEN_SEEN.get(t["id"], (0, ""))
        return {"id": t["id"], "name": t["name"], "scope": t["scope"], "created": t.get("created", 0),
                "last_used": seen[0], "ip": seen[1]}

    @api.get("/ai/tokens")
    def ai_tokens():
        return [tok_public(t) for t in load_cfg().get("ai_tokens", [])]

    @api.post("/ai/tokens")
    def ai_token_new(b: TokBody, request: Request):
        name = b.name.strip()
        if not re.fullmatch(r"[A-Za-z0-9_. -]{1,32}", name):
            herr(400, "e:tok_name")
        if b.scope not in ("read", "full"):
            herr(400, "e:bad_action")
        if len(load_cfg().get("ai_tokens", [])) >= 10:
            herr(400, "e:too_many_tokens")
        raw = "pnl_" + secrets.token_urlsafe(32)
        rec = {"id": secrets.token_hex(4), "name": name, "scope": b.scope, "created": int(time.time()),
               "hash": hashlib.sha256(raw.encode()).hexdigest()}
        mutate(lambda c: c.setdefault("ai_tokens", []).append(rec))
        note(request, f"token created: {name} ({b.scope})")
        return {"token": raw, **tok_public(rec)}

    class TokDel(BaseModel):
        id: str


    @api.post("/ai/tokens/delete")
    def ai_token_del(b: TokDel, request: Request):
        mutate(lambda c: c.update(ai_tokens=[t for t in c.get("ai_tokens", []) if t["id"] != b.id]))
        note(request, f"token revoked: {b.id}")
        return {"ok": True}

    # ── DefeQov Remote AI / MCP (panel management) ──
    class RaiCfgBody(BaseModel):
        enabled: Optional[bool] = None
        require_approval: Optional[bool] = None
        rate_per_min: Optional[int] = None
        max_read_bytes: Optional[int] = None
        max_write_bytes: Optional[int] = None
        cmd_allow: Optional[list] = None
        notes: Optional[str] = None
        blocked_globs: Optional[list] = None

    class RaiApproveBody(BaseModel):
        id: str
        action: str  # approve | reject

    @api.get("/remote-ai/status")
    def rai_status_api(request: Request):
        cfg, st = rai_cfg(), rai_state()
        pending = [x for x in rai_pending_load() if x.get("status") == "pending"]
        base = str(request.base_url).rstrip("/")
        return {
            "enabled": bool(cfg.get("enabled")),
            "has_token": bool(cfg.get("token_hash")),
            "token_hint": cfg.get("token_hint") or "",
            "require_approval": bool(cfg.get("require_approval", True)),
            "rate_per_min": int(cfg.get("rate_per_min") or 60),
            "max_read_bytes": int(cfg.get("max_read_bytes") or 512000),
            "max_write_bytes": int(cfg.get("max_write_bytes") or 256000),
            "cmd_allow": cfg.get("cmd_allow") or [],
            "blocked_globs": cfg.get("blocked_globs") or [],
            "notes": cfg.get("notes") or "",
            "state": st,
            "pending_count": len(pending),
            "mcp_endpoint": base + "/mcp",
            "mcp_sse": base + "/mcp/sse",
            "protocol": "JSON-RPC 2.0 over HTTPS (MCP tools/list, tools/call)",
            "version": VERSION,
            "tools": [t["name"] for t in rai_tool_defs()],
            "approval_tools": sorted(RAI_APPROVAL_TOOLS),
            "safe_tools": sorted(RAI_SAFE_TOOLS),
            "now": int(time.time()),
        }

    @api.post("/remote-ai/config")
    def rai_config_api(b: RaiCfgBody, request: Request):
        upd = {}
        if b.enabled is not None:
            upd["enabled"] = bool(b.enabled)
        if b.require_approval is not None:
            upd["require_approval"] = bool(b.require_approval)
        if b.rate_per_min is not None:
            v = int(b.rate_per_min)
            if not 5 <= v <= 600:
                raise HTTPException(400, "e:rai_bad")
            upd["rate_per_min"] = v
        if b.max_read_bytes is not None:
            v = int(b.max_read_bytes)
            if not 1000 <= v <= 2_000_000:
                raise HTTPException(400, "e:rai_bad")
            upd["max_read_bytes"] = v
        if b.max_write_bytes is not None:
            v = int(b.max_write_bytes)
            if not 1000 <= v <= 1_000_000:
                raise HTTPException(400, "e:rai_bad")
            upd["max_write_bytes"] = v
        if b.cmd_allow is not None:
            al = [str(x).strip() for x in b.cmd_allow if str(x).strip()]
            if len(al) > 80 or any(len(x) > 120 for x in al):
                raise HTTPException(400, "e:rai_bad")
            upd["cmd_allow"] = al
        if b.blocked_globs is not None:
            bg = [str(x).strip() for x in b.blocked_globs if str(x).strip()]
            if len(bg) > 40 or any(len(x) > 80 for x in bg):
                raise HTTPException(400, "e:rai_bad")
            upd["blocked_globs"] = bg
        if b.notes is not None:
            upd["notes"] = str(b.notes)[:500]
        if upd:
            rai_cfg_set(**upd)
        note(request, "remote-ai config " + ",".join(upd.keys()))
        return {"ok": True}

    @api.post("/remote-ai/token")
    def rai_token_new(request: Request):
        raw = "pnl_mcp_" + secrets.token_urlsafe(32)
        h = hashlib.sha256(raw.encode()).hexdigest()
        hint = raw[:12] + "…" + raw[-4:]
        rai_cfg_set(token_hash=h, token_hint=hint, enabled=True)
        note(request, "remote-ai token rotated")
        # return raw ONCE
        return {"ok": True, "token": raw, "hint": hint, "endpoint": str(request.base_url).rstrip("/") + "/mcp"}

    @api.post("/remote-ai/token/revoke")
    def rai_token_revoke(request: Request):
        rai_cfg_set(token_hash="", token_hint="", enabled=False)
        note(request, "remote-ai token revoked")
        return {"ok": True}

    @api.get("/remote-ai/approvals")
    def rai_approvals_list():
        items = rai_pending_load()
        # strip huge content for list view
        out = []
        for x in items:
            y = dict(x)
            a = dict(y.get("args") or {})
            if "content" in a and isinstance(a["content"], str) and len(a["content"]) > 500:
                a["content"] = a["content"][:500] + "…"
            y["args"] = a
            out.append(y)
        out.sort(key=lambda z: -int(z.get("t") or 0))
        return {"items": out}

    @api.post("/remote-ai/approvals")
    def rai_approvals_act(b: RaiApproveBody, request: Request):
        if b.action not in ("approve", "reject"):
            raise HTTPException(400, "e:rai_bad")
        with RAI_LOCK:
            items = rai_pending_load()
            found = None
            for x in items:
                if x.get("id") == b.id and x.get("status") == "pending":
                    found = x
                    break
            if not found:
                raise HTTPException(404, "e:rai_pending")
            if b.action == "reject":
                found["status"] = "rejected"
                found["decided"] = int(time.time())
                found["decider"] = "panel"
                rai_pending_save(items)
                note(request, f"remote-ai reject {b.id} {found.get('tool')}")
                return {"ok": True, "status": "rejected"}
            # approve → execute
            found["status"] = "approved"
            found["decided"] = int(time.time())
            found["decider"] = "panel"
            rai_pending_save(items)
        res = rai_exec_tool(found["tool"], found.get("args") or {}, "panel-approve", client_ip(request))
        with RAI_LOCK:
            items = rai_pending_load()
            for x in items:
                if x.get("id") == b.id:
                    x["exec"] = {"ok": res.get("ok"), "error": res.get("error"), "result_preview": short(json.dumps(res.get("result"), ensure_ascii=False), 300)}
            rai_pending_save(items)
        rai_act("panel", found["tool"], f"approved {b.id}", res.get("ok", False), client_ip(request))
        note(request, f"remote-ai approve {b.id} {found.get('tool')} ok={res.get('ok')}")
        return {"ok": True, "status": "approved", "exec": res}

    @api.get("/remote-ai/activity")
    def rai_activity_api(limit: int = 100, q: str = ""):
        return {"items": rai_read_act(max(1, min(limit, 300)), q)}

    @api.post("/remote-ai/test")
    def rai_test_api(request: Request):
        """Local connectivity test of tool layer (does not need MCP token)."""
        res = rai_exec_tool("ping", {}, "panel", client_ip(request))
        return res

    # ── журнали амалҳо
    @api.get("/audit")
    def audit_get(limit: int = 200, q: str = "", actor: str = ""):
        return {"items": read_audit(max(1, min(limit, 1000)), q[:80], actor[:40])}

    @api.post("/audit/clear")
    def audit_clear(request: Request):
        with AUDIT_LOCK:
            AUDIT_FILE.write_text("")
        audit(request.state.actor, "audit cleared", "", True)
        return {"ok": True}

    # ── иҷрои як фармон (барои агенти AI) — ҳамеша дар журнал
    class ExecBody(BaseModel):
        cmd: str
        cwd: str = ""
        timeout: int = 30

    def run_shell(cmd: str, timeout: int, cwd: Path):
        p = subprocess.Popen(["bash", "-lc", cmd], cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             stdin=subprocess.DEVNULL, start_new_session=True, text=True, errors="replace")
        try:
            out, err = p.communicate(timeout=timeout)
            return p.returncode, out, err
        except subprocess.TimeoutExpired:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except Exception:
                pass
            out, err = p.communicate()
            return 124, out or "", (err or "") + "\n[timeout]"

    @api.post("/exec")
    def exec_cmd(b: ExecBody, request: Request):
        if NO_EXEC:
            herr(403, "e:exec_off")
        cmd = b.cmd.strip()
        if not cmd or len(cmd) > 4000:
            herr(400, "e:cmd_empty")
        d = safe(b.cwd)
        if not d.is_dir():
            herr(400, "e:not_dir")
        rc, out, err = run_shell(cmd, max(1, min(b.timeout, 120)), d)
        note(request, f"$ {cmd[:240]} → rc={rc}")
        return {"rc": rc, "out": out[-20000:], "err": err[-8000:]}

    # ── сабти консол
    @api.get("/rec")
    def rec_list():
        items = []
        if REC_DIR.is_dir():
            for f in REC_DIR.glob("*.cmds.jsonl"):
                cid = f.name[:-len(".cmds.jsonl")]
                o = REC_DIR / f"{cid}.out"
                n = 0
                try:
                    n = sum(1 for _ in open(f, "rb"))
                except OSError:
                    pass
                items.append({"id": cid, "cmds": n, "out_size": o.stat().st_size if o.exists() else 0,
                              "mtime": int(max(f.stat().st_mtime, o.stat().st_mtime if o.exists() else 0)),
                              "live": cid in CONSOLES and CONSOLES[cid].alive})
            for f in REC_DIR.glob("*.out"):
                cid = f.stem
                if not any(x["id"] == cid for x in items):
                    items.append({"id": cid, "cmds": 0, "out_size": f.stat().st_size, "mtime": int(f.stat().st_mtime),
                                  "live": cid in CONSOLES and CONSOLES[cid].alive})
        items.sort(key=lambda x: -x["mtime"])
        return items

    @api.get("/rec/{cid}")
    def rec_get(cid: str, kind: str = "cmds", tail: int = 60000):
        if not CID_RE.match(cid):
            herr(400, "e:svc_bad")
        if kind == "cmds":
            f = REC_DIR / f"{cid}.cmds.jsonl"
            out = []
            if f.exists():
                for line in f.read_text("utf-8", "replace").splitlines()[-1000:]:
                    try:
                        out.append(json.loads(line))
                    except Exception:
                        pass
            return {"items": out}
        f = REC_DIR / f"{cid}.out"
        if not f.exists():
            herr(404, "e:no_rec")
        with open(f, "rb") as fh:
            fh.seek(0, 2)
            fh.seek(max(0, fh.tell() - max(1000, min(tail, 400000))))
            raw = fh.read().decode("utf-8", "replace")
        txt = ANSI_RE.sub("", raw).replace("\r\n", "\n").replace("\r", "\n")
        return {"text": txt}

    @api.get("/rec/{cid}/download")
    def rec_dl(cid: str, kind: str = "out"):
        if not CID_RE.match(cid):
            herr(400, "e:svc_bad")
        f = REC_DIR / (f"{cid}.out" if kind == "out" else f"{cid}.cmds.jsonl")
        if not f.exists():
            herr(404, "e:no_rec")
        return FileResponse(f, filename=f"console-{cid}.{'txt' if kind == 'out' else 'jsonl'}")

    class RecDel(BaseModel):
        id: str

    @api.post("/rec/delete")
    def rec_del(b: RecDel, request: Request):
        if not CID_RE.match(b.id):
            herr(400, "e:svc_bad")
        for suf in (".cmds.jsonl", ".out"):
            (REC_DIR / f"{b.id}{suf}").unlink(missing_ok=True)
        note(request, f"recording deleted {b.id}")
        return {"ok": True}

    # ── бэкапҳо (.tar.gz)
    BK_EXC = {"venv", ".venv", "node_modules", "__pycache__", ".cache"}
    BK_RE = re.compile(r"^[A-Za-z0-9_.-]{1,120}\.tar\.gz$")

    class BackupBody(BaseModel):
        what: str = "path"
        path: str = ""
        exclude: bool = True

    def bk_list():
        out = []
        if BACKUP_DIR.is_dir():
            for f in BACKUP_DIR.iterdir():
                if f.is_file() and BK_RE.match(f.name):
                    st = f.stat()
                    out.append({"name": f.name, "size": st.st_size, "mtime": int(st.st_mtime)})
        out.sort(key=lambda x: -x["mtime"])
        return out

    @api.get("/backups")
    def bk_get():
        return bk_list()

    @api.post("/backups")
    def bk_create(b: BackupBody, request: Request):
        BACKUP_DIR.mkdir(parents=True, exist_ok=True)
        os.chmod(BACKUP_DIR, 0o700)
        if shutil.disk_usage(BACKUP_DIR).free < 300 * 1048576:
            herr(507, "e:backup_disk")
        if b.what == "config":
            src, label = CONF_FILE, "panel-config"
        else:
            src = safe(b.path)
            if not src.exists():
                herr(400, "e:no_folder")
            label = src.name or "home"
        name = f"{re.sub(r'[^A-Za-z0-9_.-]', '_', label)[:40]}-{time.strftime('%Y%m%d-%H%M%S')}.tar.gz"
        dest, part = BACKUP_DIR / name, BACKUP_DIR / (name + ".part")
        total, skipped = 0, 0
        try:
            with tarfile.open(part, "w:gz", compresslevel=6) as tf:
                if src.is_file():
                    tf.add(src, arcname=src.name)
                else:
                    for root, dirs, files in os.walk(src):
                        rp = Path(root)
                        dirs[:] = [d for d in dirs if not (b.exclude and d in BK_EXC) and (rp / d).resolve() != BACKUP_DIR.resolve()]
                        for fn in files:
                            fp = rp / fn
                            try:
                                total += fp.lstat().st_size
                                if total > 3 * 1024 ** 3:
                                    raise OverflowError
                                tf.add(fp, arcname=str(fp.relative_to(src.parent)), recursive=False)
                            except OverflowError:
                                raise
                            except OSError:
                                skipped += 1
            os.chmod(part, 0o600)
            part.replace(dest)
        except OverflowError:
            part.unlink(missing_ok=True)
            herr(413, "e:backup_big")
        except Exception as e:
            part.unlink(missing_ok=True)
            herr(500, "e:backup_fail|" + short(str(e)))
        for old in bk_list()[30:]:
            (BACKUP_DIR / old["name"]).unlink(missing_ok=True)
        note(request, f"backup {name} ({b.what})")
        return {"ok": True, "name": name, "size": dest.stat().st_size, "skipped": skipped}

    @api.get("/backups/dl")
    def bk_dl(name: str):
        if not BK_RE.match(name) or not (BACKUP_DIR / name).is_file():
            herr(404, "e:no_backup")
        return FileResponse(BACKUP_DIR / name, filename=name, media_type="application/gzip")

    class BkDel(BaseModel):
        name: str

    @api.post("/backups/delete")
    def bk_del(b: BkDel, request: Request):
        if not BK_RE.match(b.name):
            herr(404, "e:no_backup")
        (BACKUP_DIR / b.name).unlink(missing_ok=True)
        note(request, f"backup deleted {b.name}")
        return {"ok": True}

    # ── Git deploy + webhook
    HOOK_LAST: dict = {}

    def git_deploy(name: str) -> dict:
        w = find_web(load_cfg(), name)
        if w["kind"] == "proxy":
            herr(400, "e:bad_action")
        src = safe(w.get("src", ""))
        if not (src / ".git").exists():
            herr(400, "e:no_git")
        if not shutil.which("git"):
            herr(400, "e:no_tool|git")
        req = src / "requirements.txt"
        h0 = hashlib.sha1(req.read_bytes()).hexdigest() if req.exists() else ""
        rc, out, err = run(["git", "-C", str(src), "pull", "--ff-only"], 120,
                           env=dict(os.environ, GIT_TERMINAL_PROMPT="0"))
        log = short(out + err, 1500)
        if rc != 0:
            herr(400, "e:git_fail|" + log)
        h1 = hashlib.sha1(req.read_bytes()).hexdigest() if req.exists() else ""
        built = False
        if w["kind"] in ("wsgi", "asgi") and (h0 != h1 or tool_missing(w)):
            built = start_build(name)
        else:
            web_launch(w)
        return {"ok": True, "out": log, "built": built}

    @api.post("/webs/{name}/git/pull")
    def web_git_pull(name: str, request: Request):
        r = git_deploy(name)
        note(request, f"git pull {name}: {r['out'][:120]}")
        return r

    class HookBody(BaseModel):
        on: bool = True

    @api.post("/webs/{name}/hook")
    def web_hook(name: str, b: HookBody, request: Request):
        find_web(load_cfg(), name)

        def f(c):
            for w in c.get("webs", []):
                if w["name"] == name:
                    if b.on:
                        w["hook"] = secrets.token_hex(16)
                    else:
                        w.pop("hook", None)

        c = mutate(f)
        note(request, f"webhook {'on' if b.on else 'off'} {name}")
        return {"ok": True, "hook": find_web(c, name).get("hook", "")}

    @app.api_route("/api/webhook/{name}/{token}", methods=["GET", "POST"])
    def webhook(name: str, token: str, request: Request):
        ip = request.headers.get("x-forwarded-for", request.client.host).split(",")[0].strip()
        if not NAME_RE.match(name) or not re.fullmatch(r"[0-9a-f]{32}", token):
            raise HTTPException(404, "e:hook_bad")
        w = next((x for x in load_cfg().get("webs", []) if x["name"] == name), None)
        if not w or not w.get("hook") or not hmac.compare_digest(w["hook"], token):
            audit("webhook", f"bad token {name}", "", False, ip)
            time.sleep(1)
            raise HTTPException(404, "e:hook_bad")
        if time.time() - HOOK_LAST.get(name, 0) < 10:
            raise HTTPException(429, "e:rate")
        HOOK_LAST[name] = time.time()

        def job():
            try:
                r = git_deploy(name)
                audit("webhook", f"deploy {name}", r.get("out", ""), True, ip)
            except HTTPException as e:
                audit("webhook", f"deploy {name} failed", str(e.detail), False, ip)
            except Exception as e:
                audit("webhook", f"deploy {name} failed", str(e), False, ip)

        threading.Thread(target=job, daemon=True).start()
        return {"ok": True, "queued": True}


    # ── MCP public JSON-RPC endpoint (Bearer pnl_mcp_*) ──
    def _mcp_auth(request: Request):
        h = request.headers.get("authorization", "")
        if h[:7].lower() != "bearer ":
            raise HTTPException(401, "e:auth")
        tk = rai_token_lookup(h[7:].strip())
        if not tk:
            raise HTTPException(401, "e:auth")
        ip = client_ip(request)
        cfg = rai_cfg()
        if not rai_rate_ok("mcp:" + ip, int(cfg.get("rate_per_min") or 60)):
            raise HTTPException(429, "e:too_many")
        return tk, ip

    @app.post("/mcp")
    async def mcp_rpc(request: Request):
        tk, ip = _mcp_auth(request)
        try:
            body = await request.json()
        except Exception:
            raise HTTPException(400, "e:bad_json")
        actor = "mcp:" + (tk.get("name") or "agent")
        if isinstance(body, list):
            out = [rai_mcp_dispatch(m if isinstance(m, dict) else {}, actor, ip) for m in body[:20]]
            return JSONResponse(out)
        if not isinstance(body, dict):
            raise HTTPException(400, "e:bad_json")
        return JSONResponse(rai_mcp_dispatch(body, actor, ip))

    @app.get("/mcp")
    def mcp_info(request: Request):
        """Discovery helper (no secrets). Full use requires POST + Bearer token."""
        cfg = rai_cfg()
        return {
            "name": "DefeQov Remote AI",
            "version": VERSION,
            "enabled": bool(cfg.get("enabled") and cfg.get("token_hash")),
            "transport": "json-rpc",
            "endpoint": str(request.base_url).rstrip("/") + "/mcp",
            "auth": "Authorization: Bearer <pnl_mcp_… token from panel>",
            "methods": ["initialize", "tools/list", "tools/call", "ping"],
        }

    @app.get("/mcp/sse")
    async def mcp_sse(request: Request):
        """Minimal SSE channel for MCP clients that expect an event stream.
        After connecting, clients POST JSON-RPC to /mcp with the same Bearer token.
        """
        tk, ip = _mcp_auth(request)
        from starlette.responses import StreamingResponse
        sid = secrets.token_hex(8)

        async def gen():
            endpoint = str(request.base_url).rstrip("/") + "/mcp"
            yield f"event: endpoint\ndata: {endpoint}\n\n"
            # keep-alive pings
            for _ in range(120):
                if await request.is_disconnected():
                    break
                yield f": keepalive {int(time.time())}\n\n"
                await asyncio.sleep(15)

        return StreamingResponse(gen(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


    app.include_router(api)

    # ── терминал (WebSocket ↔ PTY-и давомнок)
    @app.websocket("/ws/term")
    async def term(ws: WebSocket):
        origin = ws.headers.get("origin", "")
        c = CONSOLES.get(ws.query_params.get("id", ""))
        if not c or not check_tok(ws.cookies.get("tok")) or (origin and origin.split("://")[-1] != ws.headers.get("host")):
            await ws.close(code=1008)
            return
        await ws.accept()
        loop = asyncio.get_running_loop()
        q: asyncio.Queue = asyncio.Queue()
        snap, alive = c.attach(loop, q)
        try:
            if snap:
                await ws.send_bytes(snap)
            if not alive:
                await ws.close(code=4001)
                return
        except Exception:
            c.detach(q)
            return

        async def sender():
            try:
                while True:
                    data = await q.get()
                    if not data:
                        await ws.close(code=4001)
                        return
                    await ws.send_bytes(data)
            except Exception:
                pass

        task = asyncio.create_task(sender())
        try:
            while True:
                m = await ws.receive()
                if m["type"] == "websocket.disconnect":
                    break
                t = m.get("text")
                if not t:
                    continue
                if t[0] == "i":
                    await loop.run_in_executor(None, c.write, t[1:].encode())
                elif t[0] == "r":
                    cols, rows = map(int, t[1:].split(","))
                    c.resize(cols, rows)
        except Exception:
            pass
        finally:
            task.cancel()
            c.detach(q)

    return app


# ───────────────────────── интерфейс ─────────────────────────
HTML = r"""<!doctype html>
<html lang="en"><!--UI:5.2--><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#040704">
<script>(function(){var t=null;try{t=localStorage.getItem('theme')}catch(e){}if(t!='dark'&&t!='light')t='dark';document.documentElement.setAttribute('data-theme',t)})();</script>
<title>Alita Systems · DefeQov Panel</title>
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/xterm@5.3.0/css/xterm.css" media="print" onload="this.media='all'">
<style>
:root{--acc:#8cff1f;--acc2:#20e6c8;--onacc:#06160a;--blue:var(--acc);--blue2:#b4ff5c;
--bg:#040704;--tx:#e6efe6;--mut:#8b9b8b;--line:rgba(140,255,31,.16);--bd:rgba(255,255,255,.14);
--card:rgba(14,20,14,.84);--soft:rgba(255,255,255,.04);--btnbd:rgba(140,255,31,.38);--ic:#a4b5a4;
--hov:rgba(140,255,31,.1);--bar:rgba(255,255,255,.08);--warnbg:rgba(255,194,51,.1);--warnbd:rgba(255,194,51,.4);
--okbg:rgba(74,222,128,.1);--okbd:rgba(74,222,128,.4);--strong:#fff;--bad:#ff5d5d;--badbd:rgba(255,93,93,.45);
--ok:#4ade80;--warn:#ffc233;--glow:0 0 22px rgba(140,255,31,.22);--sh:0 8px 28px rgba(0,0,0,.45);
--topbg:rgba(4,7,4,.72);--sidebg:rgba(8,13,8,.92);--r:14px;color-scheme:dark}
:root[data-theme=light]{--acc:#2f9e0a;--acc2:#0aa890;--onacc:#fff;--blue2:#237d07;--bg:#eef4ec;--tx:#14221a;--mut:#5f7266;
--line:rgba(47,158,10,.24);--bd:rgba(20,34,26,.2);--card:rgba(255,255,255,.9);--soft:rgba(20,34,26,.04);
--btnbd:rgba(47,158,10,.5);--ic:#52665a;--hov:rgba(47,158,10,.09);--bar:rgba(20,34,26,.1);--warnbg:#fff6dc;
--warnbd:#e6c15a;--okbg:#e5f6ea;--okbd:#a9dbb7;--strong:#06120a;--bad:#d63b3b;--badbd:#e6a3a3;--ok:#1f9d4d;
--warn:#b7791f;--glow:0 0 18px rgba(47,158,10,.15);--sh:0 6px 22px rgba(20,34,26,.12);--topbg:rgba(238,244,236,.78);
--sidebg:rgba(255,255,255,.94);color-scheme:light}
*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
html{-webkit-text-size-adjust:100%;text-size-adjust:100%;font-size:14px;scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--tx);font:1rem/1.45 "Segoe UI",system-ui,-apple-system,Roboto,"Helvetica Neue",Arial,sans-serif;min-height:100vh;overflow-x:hidden}
body::before{content:"";position:fixed;inset:0;z-index:-2;background:radial-gradient(900px 520px at 88% -8%,rgba(140,255,31,.14),transparent 60%),radial-gradient(760px 520px at -8% 108%,rgba(32,230,200,.10),transparent 60%),var(--bg)}
body::after{content:"";position:fixed;inset:0;z-index:-1;pointer-events:none;opacity:.32;background-image:linear-gradient(var(--line) 1px,transparent 1px),linear-gradient(90deg,var(--line) 1px,transparent 1px);background-size:48px 48px;-webkit-mask-image:radial-gradient(ellipse at 55% 0,#000 15%,transparent 72%);mask-image:radial-gradient(ellipse at 55% 0,#000 15%,transparent 72%)}
a,.lnk{color:var(--acc);text-decoration:none;cursor:pointer}
a:hover,.lnk:hover{text-decoration:underline}
.hide{display:none!important}
::-webkit-scrollbar{width:9px;height:9px}::-webkit-scrollbar-thumb{background:var(--btnbd);border-radius:9px}::-webkit-scrollbar-track{background:transparent}
svg.pi{width:1.15rem;height:1.15rem;fill:var(--acc);vertical-align:-.2rem;margin-right:6px}

/* ───── shell ───── */
.shell{display:grid;grid-template-columns:252px minmax(0,1fr);min-height:100vh}
.side{position:sticky;top:0;height:100vh;display:flex;flex-direction:column;padding:16px 12px;border-right:1px solid var(--line);background:var(--sidebg);-webkit-backdrop-filter:blur(14px);backdrop-filter:blur(14px);z-index:60;overflow-y:auto}
.brand{display:flex;align-items:center;gap:11px;padding:4px 8px 18px}
.mark{width:42px;height:42px;border-radius:13px;display:grid;place-items:center;font-weight:800;font-size:1.35rem;color:var(--onacc);background:linear-gradient(135deg,var(--acc),var(--acc2));box-shadow:var(--glow);flex:none}
.bt b{display:block;font-size:1.06rem;letter-spacing:.16em;color:var(--strong);font-weight:700;white-space:nowrap}
.bt small{display:block;color:var(--acc);font-size:.66rem;letter-spacing:.22em;text-transform:uppercase;margin-top:1px}
#menu{display:flex;flex-direction:column;gap:3px}
#menu a{display:flex;align-items:center;gap:12px;padding:10px 12px;border-radius:12px;color:var(--tx);font-size:.98rem;border:1px solid transparent;transition:background .2s,transform .2s,border-color .2s}
#menu a svg{width:20px;height:20px;fill:var(--ic);flex:none;transition:fill .2s}
#menu a:hover{background:var(--hov);text-decoration:none;transform:translateX(3px)}
#menu a.cur{background:linear-gradient(90deg,rgba(140,255,31,.18),rgba(140,255,31,.03));border-color:var(--btnbd);color:var(--strong);box-shadow:inset 3px 0 0 var(--acc)}
#menu a.cur svg,#menu a:hover svg{fill:var(--acc)}
#menu a#logout{margin-top:6px;color:var(--bad)}#menu a#logout svg{fill:var(--bad)}
.sidestat{margin-top:auto;padding:12px;border:1px solid var(--line);border-radius:14px;background:var(--soft);display:flex;gap:10px;align-items:center}
.sidestat svg{width:28px;height:28px;fill:var(--ok);flex:none}
.sidestat b{display:block;font-size:.8rem;color:var(--mut);font-weight:500}
.sidestat span{font-size:.88rem;font-weight:600;color:var(--ok)}
.sidestat[data-s=warn] svg,.sidestat[data-s=warn] span{fill:var(--warn);color:var(--warn)}
.sidestat[data-s=bad] svg,.sidestat[data-s=bad] span{fill:var(--bad);color:var(--bad)}
.content{min-width:0;padding:0 22px 40px}
.top{position:sticky;top:0;z-index:40;display:flex;align-items:center;gap:12px;margin:0 -22px 6px;padding:12px 22px;background:var(--topbg);-webkit-backdrop-filter:blur(14px);backdrop-filter:blur(14px);border-bottom:1px solid var(--line);padding-top:max(12px,env(safe-area-inset-top))}
#pageTitle{font-size:1.25rem;font-weight:600;color:var(--strong);letter-spacing:.02em;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.sp{flex:1 1 auto}
.tools{display:flex;align-items:center;gap:8px}
.pill{display:inline-flex;align-items:center;gap:8px;border:1px solid var(--okbd);background:var(--okbg);color:var(--ok);border-radius:30px;padding:.28rem .8rem;font-size:.82rem;font-weight:600;white-space:nowrap}
.pill[data-s=warn]{border-color:var(--warnbd);background:var(--warnbg);color:var(--warn)}
.pill[data-s=bad]{border-color:var(--badbd);background:rgba(255,93,93,.1);color:var(--bad)}
.pdot{width:9px;height:9px;border-radius:50%;background:currentColor;box-shadow:0 0 0 0 currentColor;animation:pulse 2s infinite}
@keyframes pulse{0%{box-shadow:0 0 0 0 rgba(140,255,31,.5)}70%{box-shadow:0 0 0 9px rgba(140,255,31,0)}100%{box-shadow:0 0 0 0 rgba(140,255,31,0)}}
.seg{display:inline-flex;border:1px solid var(--btnbd);border-radius:10px;overflow:hidden}
.seg button{border:0;background:transparent;color:var(--acc);padding:.32rem .55rem;font:inherit;font-size:.8rem;font-weight:600;cursor:pointer;min-width:34px}
.seg button+button{border-left:1px solid var(--btnbd)}
.seg button.on{background:var(--acc);color:var(--onacc)}
.icbtn{width:36px;height:32px;border:1px solid var(--btnbd);border-radius:10px;background:transparent;display:inline-flex;align-items:center;justify-content:center;cursor:pointer;padding:0;transition:background .2s}
.icbtn:hover{background:var(--hov)}.icbtn svg{width:19px;height:19px;fill:var(--acc)}
:root[data-theme=dark] .i-moon,:root:not([data-theme=dark]) .i-sun{display:none}
.burger{display:none;background:none;border:1px solid var(--btnbd);border-radius:10px;width:38px;height:34px;padding:0;cursor:pointer;flex-direction:column;align-items:center;justify-content:center;gap:4px;flex:none}
.burger i{display:block;width:18px;height:2px;background:var(--acc);border-radius:2px}
.scrim{display:none}
#bnav{display:none}
footer{text-align:center;color:var(--mut);font-size:.8rem;margin-top:30px;letter-spacing:.12em}
.pg:not(.hide){animation:pgin .35s ease both}
@keyframes pgin{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}

/* ───── generic widgets (kept class names used by JS) ───── */
.h{font-size:1.2rem;font-weight:600;margin:24px 0 12px;padding-left:12px;border-left:3px solid var(--acc);color:var(--strong);letter-spacing:.02em;line-height:1.2}
.crumb{margin:14px 0 2px;font-size:1.1rem;word-break:break-all}
.crumb svg{width:1.3rem;height:1.3rem;fill:var(--ic);vertical-align:-.3rem;margin:0 3px}
.quota{color:var(--mut);margin:2px 0 8px;font-size:.92rem}
.ig{display:flex}
.ig input{flex:1;min-width:0;border:1px solid var(--bd);border-right:0;border-radius:12px 0 0 12px;padding:.6rem .85rem;font:inherit;font-size:1rem;color:var(--tx);background:var(--soft);outline:none;transition:border-color .2s}
.ig input+input{border-radius:0}
.ig input:focus{border-color:var(--acc)}
.ig button{border:1px solid var(--btnbd);border-radius:0 12px 12px 0;background:var(--hov);color:var(--acc);padding:0 1rem;font:inherit;font-size:1rem;font-weight:600;cursor:pointer;white-space:nowrap;transition:background .2s}
.ig button:hover{background:var(--acc);color:var(--onacc)}
.tin{width:100%;border:1px solid var(--bd);border-radius:12px;padding:.6rem .85rem;font:inherit;font-size:1rem;color:var(--tx);background:var(--soft);outline:none;transition:border-color .2s,box-shadow .2s}
.tin:focus{border-color:var(--acc);box-shadow:0 0 0 3px rgba(140,255,31,.12)}
textarea.tin{font:13px/1.45 ui-monospace,Menlo,Consolas,monospace;min-height:5.5rem;resize:vertical;white-space:pre}
select.tin{background:var(--card)}
.list{margin:12px 0;display:grid;gap:7px}
.it{display:flex;flex-wrap:wrap;align-items:center;gap:3px 10px;padding:9px 12px;border:1px solid var(--line);border-radius:12px;background:var(--soft);transition:border-color .2s,background .2s,transform .2s}
.it:hover{border-color:var(--btnbd);background:var(--hov)}
.it>.n{flex:1 1 40%;min-width:0;font-size:1.04rem;word-break:break-all}
.fi{width:1.4rem;height:1.4rem;fill:var(--ic);flex:none}
.acts{display:flex;gap:11px;align-items:center;flex-wrap:wrap}
.ic{width:1.5rem;height:1.5rem;fill:var(--ic);cursor:pointer;flex:none;transition:fill .15s,transform .15s}
.ic:hover{fill:var(--acc);transform:scale(1.15)}
.it .meta{flex:1 0 100%;padding-left:2.1rem;color:var(--mut);font-size:.8rem}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;border:1px solid var(--btnbd);background:var(--soft);color:var(--acc);border-radius:11px;padding:.42rem .8rem;font:inherit;font-size:.98rem;font-weight:500;cursor:pointer;transition:background .2s,transform .1s,box-shadow .2s,color .2s;text-decoration:none}
.btn:hover{background:var(--hov);text-decoration:none;box-shadow:var(--glow)}
.btn:active{transform:scale(.97)}
.btn.pri{background:linear-gradient(135deg,var(--acc),var(--acc2));border-color:transparent;color:var(--onacc);font-weight:700}
.btn.pri:hover{filter:brightness(1.08);box-shadow:var(--glow)}
.btn.bad{border-color:var(--badbd);color:var(--bad)}
.btn.bad:hover{background:rgba(255,93,93,.1);box-shadow:none}
.btn.grn{background:rgba(74,222,128,.14);border-color:var(--okbd);color:var(--ok)}
.btn.yel2{background:var(--warnbg);border-color:var(--warnbd);color:var(--warn)}
.btn:disabled{opacity:.45;cursor:default;box-shadow:none}
.yel{display:inline-flex;align-items:center;gap:8px;border:1px dashed var(--acc);background:var(--hov);border-radius:30px;padding:.62rem 1.2rem;font-size:1.05rem;color:var(--acc);cursor:pointer;font-weight:600;transition:background .2s,box-shadow .2s}
.yel:hover{background:rgba(140,255,31,.18);box-shadow:var(--glow)}
.yel svg{width:1.4rem;height:1.4rem;fill:var(--acc)}
#term{height:100%;background:#030603;padding:6px;border-radius:12px;border:1px solid var(--line)}
.tbar{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin:10px 0 8px}
#conInfo{color:var(--mut)}
.tbtns{display:flex;gap:6px;overflow-x:auto;max-width:100%;padding-bottom:2px}
.tbtns .btn{white-space:nowrap;padding:.3rem .65rem;flex:none}
.tstage{position:relative;height:calc(100vh - 330px);height:calc(100dvh - 330px);min-height:260px}
#selView{position:absolute;inset:0;margin:0;max-height:none;-webkit-user-select:text;user-select:text;font:13px/1.4 ui-monospace,Menlo,Consolas,monospace;white-space:pre-wrap;background:#030603;color:#d7f5d0}
.tfull{position:fixed;inset:0;z-index:80;background:var(--bg);display:flex;flex-direction:column;padding:8px 8px calc(8px + env(safe-area-inset-bottom));height:var(--vh,100dvh);overflow:hidden}
.tfull .tstage{flex:1;min-height:0;height:auto}
.tfull .keys{flex:none;flex-wrap:nowrap;overflow-x:auto}.tfull .keys .btn{flex:none}
.chips{display:flex;gap:6px;overflow-x:auto;margin-top:8px;padding-bottom:3px}
.chip{display:inline-flex;align-items:center;gap:4px;border:1px solid var(--btnbd);border-radius:20px;padding:.2rem .3rem .2rem .75rem;background:var(--soft);white-space:nowrap;flex:none;font:12.5px ui-monospace,Menlo,Consolas,monospace}
.chip a{color:var(--tx)}.chip b{color:var(--bad);cursor:pointer;padding:0 .4rem;font-weight:700}
#toast{position:fixed;left:50%;bottom:96px;transform:translate(-50%,20px);background:var(--acc);color:var(--onacc);padding:.5rem 1rem;border-radius:20px;font-weight:700;opacity:0;pointer-events:none;transition:opacity .25s,transform .25s;z-index:200}
#toast.on{opacity:1;transform:translate(-50%,0)}
.edbar{display:flex;flex-wrap:wrap;align-items:center;gap:7px;margin:12px 0}
.edbar .btn{padding:.35rem .7rem}
#edPos{color:var(--mut);font-size:.85rem;font-variant-numeric:tabular-nums}
.ig input::placeholder{overflow:hidden;text-overflow:ellipsis}
.keys{display:flex;flex-wrap:wrap;gap:7px;margin-top:9px}.keys .btn{padding:.32rem .7rem}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px}
.tile,.card,.pan{background:var(--card);border:1px solid var(--line);border-radius:var(--r);box-shadow:var(--sh);-webkit-backdrop-filter:blur(8px);backdrop-filter:blur(8px);position:relative}
.tile{padding:12px 14px;transition:border-color .2s,transform .2s}
.tile:hover{border-color:var(--btnbd);transform:translateY(-2px)}
.tile small{color:var(--mut);letter-spacing:.04em}
.tile div.v{font-size:1.6rem;font-weight:300;word-break:break-all}
.tile div.v.s{font-size:1.05rem;font-weight:500;padding:.4rem 0}
.bar{height:6px;background:var(--bar);border-radius:6px;margin:6px 0;overflow:hidden}
.bar i{display:block;height:100%;background:linear-gradient(90deg,var(--acc),var(--acc2));transition:width .8s}
textarea.ed{width:100%;height:calc(100vh - 250px);height:calc(100dvh - 250px);min-height:280px;border:1px solid var(--line);border-radius:12px;padding:10px;font:13px/1.5 ui-monospace,Menlo,Consolas,monospace;white-space:pre;overflow:auto;resize:vertical;tab-size:4;outline:none;background:rgba(0,0,0,.25);color:var(--tx)}
:root[data-theme=light] textarea.ed{background:#fff}
.card{padding:12px 14px;margin:10px 0;transition:border-color .2s}
.card small{color:var(--mut);word-break:break-all;display:block}
.card.cur{border-color:var(--acc);box-shadow:var(--glow)}
.row{display:flex;flex-wrap:wrap;align-items:center;gap:8px}
.card .acts{margin-top:9px}
.dot{width:.75rem;height:.75rem;border-radius:50%;background:var(--bd);display:inline-block;margin-right:5px;flex:none}
.dot.on{background:var(--ok);box-shadow:0 0 8px var(--ok)}
pre.log{background:rgba(0,0,0,.3);border:1px solid var(--line);border-radius:12px;padding:10px;max-height:50vh;overflow:auto;font-size:.82rem;white-space:pre-wrap;word-break:break-all;color:var(--tx)}
:root[data-theme=light] pre.log{background:#f5faf3}
.wtabs{display:flex;flex-wrap:wrap;gap:7px;margin-top:12px}
.wtab{background:var(--soft);border:1px solid var(--line);color:var(--tx);border-radius:10px;padding:.5rem .9rem;font-size:.95rem;word-break:break-all;transition:.2s}
.wtab:hover{text-decoration:none;border-color:var(--btnbd);background:var(--hov)}
.wtab.on{background:linear-gradient(135deg,var(--acc),var(--acc2));color:var(--onacc);border-color:transparent;font-weight:700}
.wf label{display:block;color:var(--mut);font-size:.85rem;margin:10px 0 4px}
.warn{background:var(--warnbg);border:1px solid var(--warnbd);border-radius:12px;padding:11px 13px;margin:12px 0;font-size:.95rem}
.warn.okm{background:var(--okbg);border-color:var(--okbd)}
.warn.badm{border-color:var(--badbd)}
.tag{font-size:.72rem;border:1px solid var(--line);border-radius:10px;padding:0 8px;margin-left:6px;color:var(--mut);vertical-align:1px}
.tag.on{color:var(--ok);border-color:var(--okbd)}
details.wf summary{cursor:pointer;color:var(--acc);margin-top:10px}
.hint{color:var(--mut);font-size:.9rem}
.tbw{overflow-x:auto;border:1px solid var(--line);border-radius:12px;background:var(--soft)}
table.tb{width:100%;border-collapse:collapse}
.tb th,.tb td{padding:8px 11px;border-bottom:1px solid var(--line);text-align:left;font-size:.92rem;white-space:nowrap}
.tb tr:last-child td{border-bottom:0}
.tb th{color:var(--mut);font-weight:600;font-size:.8rem;letter-spacing:.06em;text-transform:uppercase}
.hl li{margin:9px 0}
.bar2{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0}

/* ───── login ───── */
#login{min-height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:20px}
.lgbox{width:100%;max-width:380px;padding:28px 24px;text-align:center;background:var(--card);border:1px solid var(--btnbd);border-radius:22px;box-shadow:var(--sh),var(--glow);-webkit-backdrop-filter:blur(16px);backdrop-filter:blur(16px);animation:pgin .5s ease both}
.lgbox .mark{width:64px;height:64px;font-size:2rem;margin:0 auto 14px;border-radius:20px}
.lgbox h1{margin:0;font-size:1.5rem;letter-spacing:.18em;color:var(--strong)}
.lgbox .by{font-size:.72rem;letter-spacing:.3em;color:var(--acc);text-transform:uppercase;margin:4px 0 14px}
.lgbox input{margin:8px 0 12px;text-align:center}
.lgtop{display:flex;justify-content:flex-end;width:100%;max-width:380px;margin-bottom:16px}

/* ───── dashboard ───── */
.hero{display:flex;align-items:flex-end;justify-content:space-between;gap:12px;margin:18px 0 14px;flex-wrap:wrap}
.hero .hi{color:var(--mut);font-size:.95rem}
.hero h1{margin:0;font-size:1.9rem;font-weight:300;color:var(--strong)}
.hero h1 span{color:var(--acc);font-weight:600}
.hero .sub{color:var(--mut);font-size:.9rem;margin:2px 0 0}
.dg{display:grid;grid-template-columns:minmax(0,5fr) minmax(0,7fr);gap:14px}
.g3{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px;align-content:start}
.pan{padding:14px 16px;overflow:hidden}
.pan::after{content:"";position:absolute;left:16px;right:16px;top:0;height:1px;background:linear-gradient(90deg,transparent,var(--acc),transparent);opacity:.7}
.pan:hover{border-color:var(--btnbd)}
.phd{display:flex;align-items:center;justify-content:space-between;gap:8px;font-size:.82rem;color:var(--mut);letter-spacing:.1em;text-transform:uppercase;font-weight:600;margin-bottom:6px}
.gauge{text-align:center;padding:12px 10px 10px}
.gauge svg{width:100%;max-width:170px;display:block;margin:0 auto;overflow:visible}
.gt{fill:none;stroke:var(--bar);stroke-width:9;stroke-linecap:round}
.gv{fill:none;stroke:url(#gg);stroke-width:9;stroke-linecap:round;stroke-dasharray:0 100;transition:stroke-dasharray .9s cubic-bezier(.22,1,.36,1);filter:drop-shadow(0 0 4px var(--acc))}
.gv[data-lv=warn]{stroke:var(--warn);filter:drop-shadow(0 0 4px var(--warn))}
.gv[data-lv=bad]{stroke:var(--bad);filter:drop-shadow(0 0 5px var(--bad))}
.gnum{font-size:23px;font-weight:700;fill:var(--strong);font-variant-numeric:tabular-nums}
.glab{font-size:9px;fill:var(--mut);letter-spacing:.16em;text-transform:uppercase;font-weight:600}
.gsub{display:block;color:var(--mut);font-size:.78rem;margin-top:-4px;word-break:break-all}
.spd{padding-bottom:14px}
#spd{width:100%;max-width:340px;display:block;margin:0 auto;overflow:visible}
.spd .trk{fill:none;stroke:var(--bar);stroke-width:11;stroke-linecap:round}
.spd .val{fill:none;stroke:url(#gs);stroke-width:11;stroke-linecap:round;stroke-dasharray:0 100;transition:stroke-dasharray 1s cubic-bezier(.22,1,.36,1);filter:drop-shadow(0 0 6px var(--acc))}
.spd .tk{stroke:var(--mut);stroke-width:1.2;opacity:.55}.spd .tk.mj{stroke:var(--acc);stroke-width:2;opacity:.9}
.spd .sl{font-size:10px;fill:var(--ic);text-anchor:middle;dominant-baseline:middle;font-weight:600}
#needle{transform-origin:120px 105px;transform:rotate(-135deg);transition:transform 1.1s cubic-bezier(.34,1.35,.64,1)}
.nd{fill:var(--acc);filter:drop-shadow(0 0 5px var(--acc))}
.hub1{fill:var(--bg);stroke:var(--acc);stroke-width:3}.hub2{fill:var(--acc)}
#spdNum{font-size:30px;font-weight:700;fill:var(--strong);text-anchor:middle;font-variant-numeric:tabular-nums}
#spdUnit{font-size:11px;fill:var(--mut);text-anchor:middle;letter-spacing:.2em}
.spdrow{display:grid;grid-template-columns:repeat(3,1fr);gap:8px;text-align:center;margin-top:4px}
.spdrow small{display:block;color:var(--mut);font-size:.72rem;letter-spacing:.08em;text-transform:uppercase}
.spdrow b{font-size:1.15rem;font-weight:600;color:var(--strong);font-variant-numeric:tabular-nums}
.spdrow u{text-decoration:none;color:var(--mut);font-size:.72rem;margin-left:2px}
.spdact{display:flex;align-items:center;justify-content:center;gap:12px;margin-top:12px;flex-wrap:wrap}
.spdact small{color:var(--mut)}
.netb{font-size:.74rem;border-radius:20px;padding:.1rem .6rem;border:1px solid var(--okbd);color:var(--ok);background:var(--okbg);letter-spacing:.06em}
.netb[data-s=bad]{border-color:var(--badbd);color:var(--bad);background:rgba(255,93,93,.1)}
.cores{display:flex;align-items:flex-end;gap:4px;height:64px;margin-top:6px}
.cores i{flex:1 1 0;min-width:4px;background:var(--bar);border-radius:4px;position:relative;overflow:hidden;height:100%}
.cores i::before{content:"";position:absolute;left:0;right:0;bottom:0;height:var(--h,0%);background:linear-gradient(0deg,var(--acc),var(--acc2));transition:height .6s;border-radius:4px}
.cores i[data-lv=warn]::before{background:var(--warn)}.cores i[data-lv=bad]::before{background:var(--bad)}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-top:14px}
.kpi{display:flex;gap:11px;align-items:center;padding:12px 13px;background:var(--card);border:1px solid var(--line);border-radius:var(--r);box-shadow:var(--sh);transition:transform .2s,border-color .2s}
.kpi:hover{transform:translateY(-2px);border-color:var(--btnbd)}
.kpi .ki{width:40px;height:40px;border-radius:11px;border:1px solid var(--btnbd);background:var(--hov);display:grid;place-items:center;flex:none}
.kpi .ki svg{width:21px;height:21px;fill:var(--acc)}
.kpi small{display:block;color:var(--mut);font-size:.74rem;letter-spacing:.05em}
.kpi b{display:block;font-size:1.28rem;font-weight:600;color:var(--strong);line-height:1.15;font-variant-numeric:tabular-nums}
.kpi em{display:block;font-style:normal;color:var(--ok);font-size:.72rem}
.row2{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:14px;margin-top:14px}
.chart{width:100%;height:110px;display:block}
.chart .gl{stroke:var(--line);stroke-width:1;vector-effect:non-scaling-stroke}
.chart .ln{fill:none;stroke-width:2;vector-effect:non-scaling-stroke;stroke-linejoin:round}
.chart .ln.a{stroke:var(--acc);filter:drop-shadow(0 0 3px var(--acc))}.chart .ln.b{stroke:var(--acc2)}
.chart .ar.a{fill:url(#fa)}.chart .ar.b{fill:url(#fb)}
.leg{display:flex;gap:14px;flex-wrap:wrap;font-size:.82rem;color:var(--mut);margin-top:6px}
.leg i{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:5px}
.leg b{color:var(--strong);font-weight:600;font-variant-numeric:tabular-nums}
.donutw{display:flex;align-items:center;gap:14px;margin-bottom:8px}
.donut{width:92px;height:92px;flex:none}
.donut circle{fill:none;stroke-width:12}
.donut .dt{stroke:var(--bar)}.donut .dv{stroke:var(--acc);stroke-linecap:round;transition:stroke-dasharray .8s;filter:drop-shadow(0 0 4px var(--acc))}
.donut text{font-size:22px;font-weight:700;fill:var(--strong);text-anchor:middle;dominant-baseline:central}
.quick{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-top:14px}
.qk{display:block;padding:14px;background:var(--card);border:1px solid var(--line);border-radius:var(--r);box-shadow:var(--sh);color:var(--tx);transition:transform .2s,border-color .2s,box-shadow .2s}
.qk:hover{text-decoration:none;transform:translateY(-3px);border-color:var(--acc);box-shadow:var(--sh),var(--glow)}
.qk svg{width:26px;height:26px;fill:var(--acc)}
.qk b{display:block;font-size:1.05rem;margin-top:6px;color:var(--strong)}
.qk span{display:block;font-size:1.5rem;font-weight:300;font-variant-numeric:tabular-nums}
.qk small{color:var(--mut)}
.qk u{display:block;text-decoration:none;margin-top:8px;padding:.3rem;border:1px solid var(--btnbd);border-radius:9px;text-align:center;color:var(--acc);font-size:.85rem}
.sbar{display:flex;flex-wrap:wrap;gap:0;margin-top:14px;border:1px solid var(--line);border-radius:var(--r);background:var(--card);overflow:hidden}
.sbar>div{flex:1 1 150px;padding:11px 14px;border-right:1px solid var(--line);display:flex;gap:10px;align-items:center}
.sbar>div:last-child{border-right:0}
.sbar svg{width:24px;height:24px;fill:var(--acc);flex:none}
.sbar small{display:block;color:var(--mut);font-size:.72rem}
.sbar b{font-size:.98rem;color:var(--strong);font-variant-numeric:tabular-nums}

/* ───── responsive ───── */
@media(max-width:1180px){.dg{grid-template-columns:1fr}}
@media(min-width:760px){.it .meta{flex:0 0 auto;padding:0;min-width:230px;font-size:.92rem}.it>.n{flex:1 1 280px}}
@media(max-width:900px){
  .shell{display:block}
  .side{position:fixed;left:0;top:0;bottom:0;width:272px;max-width:84vw;transform:translateX(-105%);transition:transform .3s cubic-bezier(.22,1,.36,1);box-shadow:var(--sh)}
  body.navopen .side{transform:none}
  .scrim{display:block;position:fixed;inset:0;background:rgba(0,0,0,.55);z-index:55;opacity:0;pointer-events:none;transition:opacity .3s}
  body.navopen .scrim{opacity:1;pointer-events:auto}
  .burger{display:flex}
  .content{padding:0 12px 92px}
  .top{margin:0 -12px 4px;padding:10px 12px;padding-top:max(10px,env(safe-area-inset-top))}
  #pageTitle{font-size:1.1rem}
  #bnav{display:flex;position:fixed;left:0;right:0;bottom:0;z-index:45;justify-content:space-around;padding:6px 6px calc(6px + env(safe-area-inset-bottom));background:var(--sidebg);-webkit-backdrop-filter:blur(14px);backdrop-filter:blur(14px);border-top:1px solid var(--line)}
  #bnav a{flex:1;display:flex;flex-direction:column;align-items:center;gap:2px;padding:5px 0;border-radius:10px;color:var(--mut);font-size:.66rem}
  #bnav a:hover{text-decoration:none}
  #bnav a svg{width:22px;height:22px;fill:var(--ic)}
  #bnav a.cur{color:var(--acc)}#bnav a.cur svg{fill:var(--acc)}
  .hero h1{font-size:1.5rem}
  .tin,.ig input{font-size:16px}
  .acts{gap:15px}.ic{width:1.65rem;height:1.65rem}
}
@media(max-width:640px){
  .g3{gap:8px}.gauge{padding:10px 4px 8px}.gnum{font-size:25px}
  .pill span.pt{display:none}
  .seg button{padding:.3rem .45rem;min-width:30px}
  .kpis,.quick{grid-template-columns:repeat(2,minmax(0,1fr));gap:9px}
  .row2{grid-template-columns:1fr}
  .sbar>div{flex:1 1 45%}
  .tiles{grid-template-columns:repeat(2,minmax(0,1fr))}
}
@media(max-width:380px){.top .seg{display:none}}
@media(prefers-reduced-motion:reduce){*,*::before,*::after{animation:none!important;transition:none!important}}
/* ───── v5: toasts · modal · busy · system ───── */
#toasts{position:fixed;left:50%;bottom:calc(86px + env(safe-area-inset-bottom));transform:translateX(-50%);z-index:300;display:flex;flex-direction:column;gap:8px;align-items:center;width:min(92vw,460px);pointer-events:none}
.toast{pointer-events:auto;width:100%;padding:.65rem 1rem;border-radius:14px;border:1px solid var(--btnbd);background:var(--card);color:var(--tx);box-shadow:var(--sh);-webkit-backdrop-filter:blur(12px);backdrop-filter:blur(12px);font-weight:600;font-size:.95rem;animation:tin .25s ease both;cursor:pointer;word-break:break-word}
.toast.ok{border-color:var(--okbd);color:var(--ok)}.toast.bad{border-color:var(--badbd);color:var(--bad)}
.toast.out{opacity:0;transform:translateY(8px);transition:.3s}
@keyframes tin{from{opacity:0;transform:translateY(12px)}to{opacity:1;transform:none}}
@media(min-width:901px){#toasts{bottom:24px}}
.mdl{position:fixed;inset:0;z-index:400;background:rgba(0,0,0,.6);display:flex;align-items:center;justify-content:center;padding:16px;-webkit-backdrop-filter:blur(3px);backdrop-filter:blur(3px);animation:pgin .2s ease both}
.mbox{width:100%;max-width:460px;max-height:90vh;overflow:auto;background:var(--card);border:1px solid var(--btnbd);border-radius:18px;padding:18px;box-shadow:var(--sh),var(--glow);-webkit-backdrop-filter:blur(16px);backdrop-filter:blur(16px)}
:root[data-theme=dark] .mbox{background:#0b120b}
.mbox .mt{font-size:1.1rem;font-weight:700;color:var(--strong);margin-bottom:8px}
.mbox .mb{margin-bottom:12px;word-break:break-word}
.mbox .ml{display:block;color:var(--mut);font-size:.82rem;margin:10px 0 4px}
.mbox pre.log{max-height:40vh;margin:8px 0}
.mf{display:flex;gap:8px;justify-content:flex-end;margin-top:14px;flex-wrap:wrap}
.btn.busy,.icbtn.busy{position:relative;pointer-events:none;color:transparent!important}
.btn.busy::after{content:"";position:absolute;width:15px;height:15px;border:2px solid var(--acc);border-right-color:transparent;border-radius:50%;animation:spin .7s linear infinite}
.btn.pri.busy::after{border-color:var(--onacc);border-right-color:transparent}
svg.ic.busy{opacity:.35;animation:spin .8s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
.tb td.cmd{max-width:340px;overflow:hidden;text-overflow:ellipsis;font:12px ui-monospace,Menlo,Consolas,monospace}
.tb td.pa{white-space:nowrap}.tb td.pa .btn{padding:.1rem .45rem;margin-left:4px}
.tb tr.hot td{background:rgba(255,93,93,.08)}
.tb td:first-child{font-variant-numeric:tabular-nums}
.tfs{display:flex;gap:16px;flex-wrap:wrap;align-items:flex-start;margin-top:12px}
.qr svg{width:190px;height:190px;background:#fff;border-radius:10px;padding:6px;display:block}
code.sec{display:block;word-break:break-all;padding:.5rem .7rem;border:1px dashed var(--btnbd);border-radius:10px;background:var(--soft);font-size:1rem;letter-spacing:.06em;margin:6px 0}
code{font:12.5px ui-monospace,Menlo,Consolas,monospace}
.row.fl{gap:8px;align-items:stretch}
#fileQ,#portQ,#auQ{margin:8px 0}
.filt{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:8px 0}
.filt .tin{flex:1;min-width:150px;width:auto}
@media(max-width:640px){.tb th,.tb td{padding:7px 8px}.tb td.cmd{max-width:180px}}
/* ───── v5.1: compact + light (less paint work, no blur) ───── */
html{font-size:13px}
*,*::before,*::after{-webkit-backdrop-filter:none!important;backdrop-filter:none!important}
body::after{display:none}
.gv,.spd .val,.nd,.chart .ln.a,.donut .dv{filter:none!important}
.pan,.tile,.card,.kpi,.qk,.side,.lgbox{box-shadow:none}
.shell{grid-template-columns:216px minmax(0,1fr)}
.side{padding:12px 9px;background:var(--sidebg)}
.brand{padding:2px 6px 12px}.mark{width:34px;height:34px;border-radius:10px;font-size:1.1rem}
.bt b{font-size:.95rem}.bt small{font-size:.58rem}
#menu a{padding:7px 10px;font-size:.92rem;gap:10px;border-radius:10px}#menu a svg{width:18px;height:18px}
.sidestat{padding:9px}.sidestat svg{width:22px;height:22px}
.content{padding:0 16px 28px}
.top{margin:0 -16px 2px;padding:8px 16px;background:var(--topbg)}
#pageTitle{font-size:1.05rem}
.pill{padding:.18rem .65rem;font-size:.76rem}
.seg button{padding:.24rem .45rem;font-size:.74rem;min-width:30px}.icbtn{width:32px;height:28px}
.h{margin:14px 0 8px;font-size:1.02rem;padding-left:9px}
.crumb{margin:8px 0 2px;font-size:1rem}.quota{margin:0 0 6px;font-size:.84rem}
.list{margin:8px 0;gap:5px}
.it{padding:5px 10px;border-radius:10px}.it>.n{font-size:.95rem}
.it .meta{padding-left:1.8rem;font-size:.74rem}
.fi{width:1.15rem;height:1.15rem}.ic{width:1.2rem;height:1.2rem}.acts{gap:9px}
.btn{padding:.28rem .65rem;font-size:.88rem;border-radius:9px}
.yel{padding:.45rem .9rem;font-size:.95rem}
.tin,.ig input{padding:.4rem .65rem;font-size:.93rem;border-radius:9px}.ig input{border-radius:9px 0 0 9px}
.ig button{padding:0 .8rem;font-size:.9rem;border-radius:0 9px 9px 0}
.card{padding:9px 11px;margin:8px 0}.pan{padding:9px 12px}
.tile{padding:8px 10px}.tile div.v{font-size:1.2rem}
.tiles{grid-template-columns:repeat(auto-fit,minmax(135px,1fr));gap:8px}
.hero{margin:8px 0 8px}.hero h1{font-size:1.35rem}.hero .sub{font-size:.8rem}
.dg,.g3,.kpis,.row2,.quick{gap:9px}.kpis,.row2,.quick{margin-top:9px}
.kpis{grid-template-columns:repeat(auto-fit,minmax(130px,1fr))}
.kpi{padding:8px 10px;gap:9px}.kpi .ki{width:30px;height:30px;border-radius:9px}.kpi .ki svg{width:17px;height:17px}.kpi b{font-size:1.05rem}
.gauge{padding:8px 6px}.gauge svg{max-width:112px}.gnum{font-size:21px}
#spd{max-width:250px}.spd{padding-bottom:9px}.spdrow b{font-size:1rem}
.cores{height:44px}.chart{height:84px}
.qk{padding:10px}.qk svg{width:21px;height:21px}.qk span{font-size:1.2rem}.qk b{font-size:.95rem;margin-top:3px}
.sbar>div{padding:8px 11px}.sbar svg{width:20px;height:20px}
.phd{font-size:.72rem;margin-bottom:4px}
.tb th,.tb td{padding:6px 9px;font-size:.84rem}
.tstage{height:calc(100vh - 290px);height:calc(100dvh - 290px)}
textarea.ed{height:calc(100vh - 220px);height:calc(100dvh - 220px)}
.pg:not(.hide){animation-duration:.18s}
.fl{display:block;color:var(--mut);font-size:.78rem;margin:8px 0 3px}
.drv-code{font:700 1.7rem ui-monospace,Menlo,Consolas,monospace;letter-spacing:.22em;text-align:center;padding:.5rem;border:1px dashed var(--acc);border-radius:12px;color:var(--acc);margin:6px 0}
@media(max-width:900px){
  .content{padding:0 10px 74px}.top{margin:0 -10px 2px;padding:7px 10px;padding-top:max(7px,env(safe-area-inset-top))}
  .ic{width:1.35rem;height:1.35rem}.acts{gap:12px}
  #bnav{padding:3px 4px calc(3px + env(safe-area-inset-bottom))}#bnav a{padding:3px 0;font-size:.6rem}#bnav a svg{width:20px;height:20px}
  .hero h1{font-size:1.2rem}.gauge svg{max-width:96px}.gnum{font-size:23px}
  .tstage{height:calc(100vh - 270px);height:calc(100dvh - 270px)}
}
@media(max-width:640px){.kpis,.quick{grid-template-columns:repeat(2,minmax(0,1fr));gap:7px}.g3{gap:6px}.pan{padding:8px 9px}}
</style></head>
<body>
<svg width="0" height="0" style="position:absolute" aria-hidden="true"><defs>
<linearGradient id="gg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="var(--acc)"/><stop offset="1" stop-color="var(--acc2)"/></linearGradient>
<linearGradient id="gs" x1="0" y1="1" x2="1" y2="0"><stop offset="0" stop-color="var(--acc2)"/><stop offset=".55" stop-color="var(--acc)"/><stop offset="1" stop-color="#ffb020"/></linearGradient>
<linearGradient id="fa" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="var(--acc)" stop-opacity=".38"/><stop offset="1" stop-color="var(--acc)" stop-opacity="0"/></linearGradient>
<linearGradient id="fb" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="var(--acc2)" stop-opacity=".30"/><stop offset="1" stop-color="var(--acc2)" stop-opacity="0"/></linearGradient>
</defs>
<symbol id="i-trash" viewBox="0 0 24 24"><path d="M6 19c0 1.1.9 2 2 2h8c1.1 0 2-.9 2-2V7H6v12zM19 4h-3.5l-1-1h-5l-1 1H5v2h14V4z"/></symbol>
<symbol id="i-dl" viewBox="0 0 24 24"><path d="M19 9h-4V3H9v6H5l7 7 7-7zM5 18v2h14v-2H5z"/></symbol>
<symbol id="i-edit" viewBox="0 0 24 24"><path d="M3 17.25V21h3.75L17.81 9.94l-3.75-3.75L3 17.25zM20.71 7.04c.39-.39.39-1.02 0-1.41l-2.34-2.34c-.39-.39-1.02-.39-1.41 0l-1.83 1.83 3.75 3.75 1.83-1.83z"/></symbol>
<symbol id="i-tag" viewBox="0 0 24 24"><path d="M17.63 5.84C17.27 5.33 16.67 5 16 5L5 5.01C3.9 5.01 3 5.9 3 7v10c0 1.1.9 1.99 2 1.99L16 19c.67 0 1.27-.33 1.63-.84L22 12l-4.37-6.16z"/></symbol>
<symbol id="i-file" viewBox="0 0 24 24"><path d="M6 2c-1.1 0-1.99.9-1.99 2L4 20c0 1.1.89 2 1.99 2H18c1.1 0 2-.9 2-2V8l-6-6H6zm7 7V3.5L18.5 9H13z"/></symbol>
<symbol id="i-folder" viewBox="0 0 24 24"><path d="M10 4H4c-1.1 0-1.99.9-1.99 2L2 18c0 1.1.9 2 2 2h16c1.1 0 2-.9 2-2V8c0-1.1-.9-2-2-2h-8l-2-2z"/></symbol>
<symbol id="i-up" viewBox="0 0 24 24"><path d="M9 16h6v-6h4l-7-7-7 7h4zm-4 2h14v2H5z"/></symbol>
<symbol id="i-zip" viewBox="0 0 24 24"><path d="M20.55 5.22l-1.39-1.68C18.88 3.21 18.47 3 18 3H6c-.47 0-.88.21-1.15.55L3.46 5.22C3.17 5.57 3 6.01 3 6.5V19c0 1.1.89 2 2 2h14c1.1 0 2-.9 2-2V6.5c0-.49-.17-.93-.45-1.28zM12 9.5l5.5 5.5H14v2h-4v-2H6.5L12 9.5zM5.12 5l.82-1h12l.93 1H5.12z"/></symbol>
<symbol id="i-list" viewBox="0 0 24 24"><path d="M3 13h2v-2H3v2zm0 4h2v-2H3v2zm0-8h2V7H3v2zm4 4h14v-2H7v2zm0 4h14v-2H7v2zM7 7v2h14V7H7z"/></symbol>
<symbol id="i-copy" viewBox="0 0 24 24"><path d="M16 1H4c-1.1 0-2 .9-2 2v14h2V3h12V1zm3 4H8c-1.1 0-2 .9-2 2v14c0 1.1.9 2 2 2h11c1.1 0 2-.9 2-2V7c0-1.1-.9-2-2-2zm0 16H8V7h11v14z"/></symbol>
<symbol id="i-move" viewBox="0 0 24 24"><path fill-rule="evenodd" d="M20 6h-8l-2-2H4c-1.1 0-1.99.9-1.99 2L2 18c0 1.1.9 2 2 2h16c1.1 0 2-.9 2-2V8c0-1.1-.9-2-2-2zm-6 12v-3h-4v-2h4v-3l4 4-4 4z"/></symbol>
<symbol id="i-sun" viewBox="0 0 24 24"><path d="M6.76 4.84l-1.8-1.79-1.41 1.41 1.79 1.79 1.42-1.41zM4 10.5H1v2h3v-2zm9-9.95h-2V3.5h2V.55zm7.45 3.91l-1.41-1.41-1.79 1.79 1.41 1.41 1.79-1.79zm-3.21 13.7l1.79 1.8 1.41-1.41-1.8-1.79-1.4 1.4zM20 10.5v2h3v-2h-3zm-8-5c-3.31 0-6 2.69-6 6s2.69 6 6 6 6-2.69 6-6-2.69-6-6-6zm-1 16.95h2V19.5h-2v2.95zm-7.45-3.91l1.41 1.41 1.79-1.8-1.41-1.41-1.79 1.8z"/></symbol>
<symbol id="i-moon" viewBox="0 0 24 24"><path d="M10 2c-1.82 0-3.53.5-5 1.35C7.99 5.08 10 8.3 10 12s-2.01 6.92-5 8.65C6.47 21.5 8.18 22 10 22c5.52 0 10-4.48 10-10S15.52 2 10 2z"/></symbol>
<symbol id="i-dash" viewBox="0 0 24 24"><path d="M3 13h8V3H3v10zm0 8h8v-6H3v6zm10 0h8V11h-8v10zm0-18v6h8V3h-8z"/></symbol>
<symbol id="i-term" viewBox="0 0 24 24"><path d="M20 4H4c-1.1 0-2 .9-2 2v12c0 1.1.9 2 2 2h16c1.1 0 2-.9 2-2V6c0-1.1-.9-2-2-2zm0 14H4V8h16v10zm-2-1h-6v-2h6v2zM7.5 17l-1.41-1.41L8.67 13l-2.59-2.59L7.5 9l4 4-4 4z"/></symbol>
<symbol id="i-globe" viewBox="0 0 24 24"><path d="M11.99 2C6.47 2 2 6.48 2 12s4.47 10 9.99 10C17.52 22 22 17.52 22 12S17.52 2 11.99 2zm6.93 6h-2.95c-.32-1.25-.78-2.45-1.38-3.56 1.84.63 3.37 1.91 4.33 3.56zM12 4.04c.83 1.2 1.48 2.53 1.91 3.96h-3.82c.43-1.43 1.08-2.76 1.91-3.96zM4.26 14C4.1 13.36 4 12.69 4 12s.1-1.36.26-2h3.38c-.08.66-.14 1.32-.14 2 0 .68.06 1.34.14 2H4.26zm.82 2h2.95c.32 1.25.78 2.45 1.38 3.56-1.84-.63-3.37-1.9-4.33-3.56zm2.95-8H5.08c.96-1.66 2.49-2.93 4.33-3.56C8.81 5.55 8.35 6.75 8.03 8zM12 19.96c-.83-1.2-1.48-2.53-1.91-3.96h3.82c-.43 1.43-1.08 2.76-1.91 3.96zM14.34 14H9.66c-.09-.66-.16-1.32-.16-2 0-.68.07-1.35.16-2h4.68c.09.65.16 1.32.16 2 0 .68-.07 1.34-.16 2zm.25 5.56c.6-1.11 1.06-2.31 1.38-3.56h2.95c-.96 1.65-2.49 2.93-4.33 3.56zM16.36 14c.08-.66.14-1.32.14-2 0-.68-.06-1.34-.14-2h3.38c.16.64.26 1.31.26 2s-.1 1.36-.26 2h-3.38z"/></symbol>
<symbol id="i-bolt" viewBox="0 0 24 24"><path d="M7 2v11h3v9l7-12h-4l4-8z"/></symbol>
<symbol id="i-wifi" viewBox="0 0 24 24"><path d="M1 9l2 2c4.97-4.97 13.03-4.97 18 0l2-2C16.93 2.93 7.08 2.93 1 9zm8 8l3 3 3-3c-1.65-1.66-4.34-1.66-6 0zm-4-4l2 2c2.76-2.76 7.24-2.76 10 0l2-2C15.14 9.14 8.87 9.14 5 13z"/></symbol>
<symbol id="i-user" viewBox="0 0 24 24"><path d="M12 12c2.21 0 4-1.79 4-4s-1.79-4-4-4-4 1.79-4 4 1.79 4 4 4zm0 2c-2.67 0-8 1.34-8 4v2h16v-2c0-2.66-5.33-4-8-4z"/></symbol>
<symbol id="i-help" viewBox="0 0 24 24"><path d="M11 18h2v-2h-2v2zm1-16C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm0 18c-4.41 0-8-3.59-8-8s3.59-8 8-8 8 3.59 8 8-3.59 8-8 8zm0-14c-2.21 0-4 1.79-4 4h2c0-1.1.9-2 2-2s2 .9 2 2c0 2-3 1.75-3 5h2c0-2.25 3-2.5 3-5 0-2.21-1.79-4-4-4z"/></symbol>
<symbol id="i-logout" viewBox="0 0 24 24"><path d="M17 7l-1.41 1.41L18.17 11H8v2h10.17l-2.58 2.58L17 17l5-5zM4 5h8V3H4c-1.1 0-2 .9-2 2v14c0 1.1.9 2 2 2h8v-2H4V5z"/></symbol>
<symbol id="i-shield" viewBox="0 0 24 24"><path d="M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4zm-2 16l-4-4 1.41-1.41L10 14.17l6.59-6.59L18 9l-8 8z"/></symbol>
<symbol id="i-cpu" viewBox="0 0 24 24"><path d="M15 9H9v6h6V9zm-2 4h-2v-2h2v2zm8-2V9h-2V7c0-1.1-.9-2-2-2h-2V3h-2v2h-2V3H9v2H7c-1.1 0-2 .9-2 2v2H3v2h2v2H3v2h2v2c0 1.1.9 2 2 2h2v2h2v-2h2v2h2v-2h2c1.1 0 2-.9 2-2v-2h2v-2h-2v-2h2zm-4 6H7V7h10v10z"/></symbol>
<symbol id="i-disk" viewBox="0 0 24 24"><path d="M2 20h20v-4H2v4zm2-3h2v2H4v-2zM2 4v4h20V4H2zm4 3H4V5h2v2zm-4 7h20v-4H2v4zm2-3h2v2H4v-2z"/></symbol>
<symbol id="i-ram" viewBox="0 0 24 24"><path d="M2 7v10h20V7H2zm18 8H4V9h16v6zM6 10h2v4H6zm4 0h2v4h-2zm4 0h2v4h-2z"/></symbol>
<symbol id="i-clock" viewBox="0 0 24 24"><path d="M11.99 2C6.47 2 2 6.48 2 12s4.47 10 9.99 10C17.52 22 22 17.52 22 12S17.52 2 11.99 2zM12 20c-4.42 0-8-3.58-8-8s3.58-8 8-8 8 3.58 8 8-3.58 8-8 8zm.5-13H11v6l5.25 3.15.75-1.23-4.5-2.67z"/></symbol>
<symbol id="i-speed" viewBox="0 0 24 24"><path d="M20.38 8.57l-1.23 1.85a8 8 0 0 1-.22 7.58H5.07A8 8 0 0 1 15.58 6.85l1.85-1.23A10 10 0 0 0 3.35 19a2 2 0 0 0 1.72 1h13.85a2 2 0 0 0 1.74-1 10 10 0 0 0-.27-10.44zm-9.79 6.84a2 2 0 0 0 2.83 0l5.66-8.49-8.49 5.66a2 2 0 0 0 0 2.83z"/></symbol>
<symbol id="i-temp" viewBox="0 0 24 24"><path d="M15 13V5c0-1.66-1.34-3-3-3S9 3.34 9 5v8c-1.21.91-2 2.37-2 4 0 2.76 2.24 5 5 5s5-2.24 5-5c0-1.63-.79-3.09-2-4zm-4-8c0-.55.45-1 1-1s1 .45 1 1h-1v1h1v2h-1v1h1v2h-2V5z"/></symbol>
<symbol id="i-swap" viewBox="0 0 24 24"><path d="M6.99 11L3 15l3.99 4v-3H14v-2H6.99v-3zM21 9l-3.99-4v3H10v2h7.01v3L21 9z"/></symbol>
<symbol id="i-ai" viewBox="0 0 24 24"><path d="M12 2a2 2 0 0 1 2 2c0 .74-.4 1.39-1 1.73V7h1a7 7 0 0 1 7 7h1a1 1 0 1 1 0 2h-1.07A7.001 7.001 0 0 1 14 22h-4a7.001 7.001 0 0 1-5.93-11H3a1 1 0 1 1 0-2h1a7 7 0 0 1 7-7h1V5.73A2 2 0 0 1 12 2zm-2 9a1 1 0 1 0 0 2 1 1 0 0 0 0-2zm4 0a1 1 0 1 0 0 2 1 1 0 0 0 0-2zm-5 4.5c.5 1.2 1.65 2 3 2s2.5-.8 3-2h-6z"/></symbol>
<symbol id="i-cloud" viewBox="0 0 24 24"><path d="M19.35 10.04C18.67 6.59 15.64 4 12 4 9.11 4 6.6 5.64 5.35 8.04 2.34 8.36 0 10.91 0 14c0 3.31 2.69 6 6 6h13c2.76 0 5-2.24 5-5 0-2.64-2.05-4.78-4.65-4.96zM14 13v4h-4v-4H7l5-5 5 5h-3z"/></symbol>
<symbol id="i-proc" viewBox="0 0 24 24"><path d="M3 5v14h18V5H3zm16 12H5V7h14v10zM7 9h2v6H7zm4 2h2v4h-2zm4-1h2v5h-2z"/></symbol>
</svg>

<div id="login" class="hide">
  <div class="lgtop"><div class="tools"><div class="seg" data-lang-bar data-dyn></div><button type="button" class="icbtn" data-theme-btn><svg class="i-sun"><use href="#i-sun"/></svg><svg class="i-moon"><use href="#i-moon"/></svg></button></div></div>
  <div class="lgbox">
    <div class="mark">A</div>
    <h1>ALITA SYSTEMS</h1>
    <div class="by">DefeQov Panel</div>
    <input class="tin" id="pw" type="password" placeholder="Password" autocomplete="current-password">
    <input class="tin hide" id="code" placeholder="6-digit code or recovery code" inputmode="numeric" autocomplete="one-time-code">
    <button class="btn pri" id="loginBtn" style="width:100%;padding:.65rem">Log in</button>
    <p id="lerr" style="color:var(--bad);min-height:1.2em" data-dyn></p>
  </div>
</div>

<div id="app" class="shell hide">
<aside class="side">
  <div class="brand"><div class="mark">A</div><div class="bt"><b>ALITA SYSTEMS</b><small>DefeQov Panel</small></div></div>
  <nav id="menu">
  <a href="#/" data-r="dash"><svg><use href="#i-dash"/></svg><span>Dashboard</span></a>
  <a href="#/consoles" data-r="consoles"><svg><use href="#i-term"/></svg><span>Consoles</span></a>
  <a href="#/files" data-r="files"><svg><use href="#i-folder"/></svg><span>Files</span></a>
  <a href="#/web" data-r="web"><svg><use href="#i-globe"/></svg><span>Web</span></a>
  <a href="#/tasks" data-r="tasks"><svg><use href="#i-bolt"/></svg><span>Tasks</span></a>
  <a href="#/system" data-r="system"><svg><use href="#i-proc"/></svg><span>System</span></a>
  <a href="#/drive" data-r="drive"><svg><use href="#i-cloud"/></svg><span>Google Drive</span></a>
  <a href="#/remote" data-r="remote"><svg><use href="#i-ai"/></svg><span>Remote AI</span></a>
  <a href="#/net" data-r="net"><svg><use href="#i-wifi"/></svg><span>Network</span></a>
  <a href="#/account" data-r="account"><svg><use href="#i-user"/></svg><span>Account</span></a>
  <a href="#/help" data-r="help"><svg><use href="#i-help"/></svg><span>Help</span></a>
  <a id="logout" class="lnk"><svg><use href="#i-logout"/></svg><span>Log out</span></a>
  </nav>
  <div class="sidestat" id="sideStat" data-s="ok"><svg><use href="#i-shield"/></svg><div><b>System status</b><span id="sideTxt" data-dyn>…</span></div></div>
</aside>
<div class="scrim" id="scrim"></div>
<div class="content">
<header class="top">
  <button type="button" class="burger" id="burger" aria-label="Menu"><i></i><i></i><i></i></button>
  <div id="pageTitle" data-dyn>Dashboard</div>
  <div class="sp"></div>
  <div class="pill" id="sysPill" data-s="ok"><i class="pdot"></i><span class="pt" id="sysTxt" data-dyn>…</span></div>
  <div class="tools"><div class="seg" data-lang-bar data-dyn></div><button type="button" class="icbtn" data-theme-btn><svg class="i-sun"><use href="#i-sun"/></svg><svg class="i-moon"><use href="#i-moon"/></svg></button></div>
</header>
<main>
<section id="p-dash" class="pg hide">
  <div class="hero"><div>
    <div class="hi">Welcome back</div>
    <h1><span id="hiName" data-dyn>admin</span></h1>
    <p class="sub" id="hiSub" data-dyn></p></div></div>

  <div class="dg">
    <div class="pan spd">
      <div class="phd"><span><svg class="pi"><use href="#i-speed"/></svg>Internet speed</span><span class="netb" id="netBadge" data-dyn>…</span></div>
      <svg id="spd" viewBox="0 0 240 200" aria-hidden="true"></svg>
      <div class="spdrow">
        <div><small>Received</small><b id="rxV" data-dyn>0.00</b><u>Mbps</u></div>
        <div><small>Sent</small><b id="txV" data-dyn>0.00</b><u>Mbps</u></div>
        <div><small>Ping</small><b id="pingV" data-dyn>—</b><u>ms</u></div>
      </div>
      <div class="spdact"><button class="btn pri" id="spdBtn">Test speed</button><small id="spdRes" data-dyn></small></div>
    </div>
    <div class="g3">
      <div class="pan gauge">
  <svg viewBox="0 0 120 104" aria-hidden="true"><path class="gt" d="M26.06 93.94A48 48 0 1 1 93.94 93.94"/><path class="gv" id="gCpuP" pathLength="100" d="M26.06 93.94A48 48 0 1 1 93.94 93.94"/>
  <text class="gnum" id="gCpuV" x="60" y="62" text-anchor="middle">0%</text><text class="glab" id="gCpuL" x="60" y="80" text-anchor="middle">Cpu</text></svg>
  <small class="gsub" id="gCpuS" data-dyn>&nbsp;</small></div>
      <div class="pan gauge">
  <svg viewBox="0 0 120 104" aria-hidden="true"><path class="gt" d="M26.06 93.94A48 48 0 1 1 93.94 93.94"/><path class="gv" id="gRamP" pathLength="100" d="M26.06 93.94A48 48 0 1 1 93.94 93.94"/>
  <text class="gnum" id="gRamV" x="60" y="62" text-anchor="middle">0%</text><text class="glab" id="gRamL" x="60" y="80" text-anchor="middle">Ram</text></svg>
  <small class="gsub" id="gRamS" data-dyn>&nbsp;</small></div>
      <div class="pan gauge">
  <svg viewBox="0 0 120 104" aria-hidden="true"><path class="gt" d="M26.06 93.94A48 48 0 1 1 93.94 93.94"/><path class="gv" id="gDiskP" pathLength="100" d="M26.06 93.94A48 48 0 1 1 93.94 93.94"/>
  <text class="gnum" id="gDiskV" x="60" y="62" text-anchor="middle">0%</text><text class="glab" id="gDiskL" x="60" y="80" text-anchor="middle">Disk</text></svg>
  <small class="gsub" id="gDiskS" data-dyn>&nbsp;</small></div>
      <div class="pan" style="grid-column:1/-1">
        <div class="phd"><span><svg class="pi"><use href="#i-cpu"/></svg>CPU cores</span><span id="coreN" data-dyn></span></div>
        <div class="cores" id="cores" data-dyn></div>
      </div>
    </div>
  </div>

  <div class="kpis" id="kpis" data-dyn></div>

  <div class="row2">
    <div class="pan"><div class="phd"><span>Live usage</span><span>CPU · RAM</span></div>
      <svg class="chart" id="chUse" viewBox="0 0 300 90" preserveAspectRatio="none" data-dyn></svg>
      <div class="leg" id="legUse" data-dyn></div></div>
    <div class="pan"><div class="phd"><span>Network traffic</span><span>Mbps</span></div>
      <svg class="chart" id="chNet" viewBox="0 0 300 90" preserveAspectRatio="none" data-dyn></svg>
      <div class="leg" id="legNet" data-dyn></div></div>
  </div>

  <div class="row2">
    <div class="pan"><div class="phd"><span>Always-on tasks</span><a href="#/tasks">Manage</a></div>
      <div class="donutw"><svg class="donut" viewBox="0 0 120 120"><circle class="dt" cx="60" cy="60" r="46"/><circle class="dv" id="dnV" cx="60" cy="60" r="46" pathLength="100" stroke-dasharray="0 100" transform="rotate(-90 60 60)"/><text id="dnT" x="60" y="60" data-dyn>0</text></svg><div class="hint" id="dnS" data-dyn></div></div>
      <div id="dashTasks" data-dyn></div></div>
    <div class="pan"><div class="phd"><span>Web apps</span><a href="#/web">Manage</a></div><div id="dashWeb" data-dyn></div></div>
    <div class="pan"><div class="phd"><span>Consoles</span><a href="#/consoles">Manage</a></div><div id="dashCons" data-dyn></div></div>
  </div>

  <h2 class="h">Quick access</h2>
  <div class="quick" id="quick" data-dyn></div>
  <div class="sbar" id="sbar" data-dyn></div>
</section>

<section id="p-consoles" class="pg hide">
  <h2 class="h">Consoles</h2>
  <p>Start a new console:</p>
  <div class="row"><button class="btn pri" id="newBash">＋ Bash</button><button class="btn pri" id="newPy">＋ Python 3</button></div>
  <div id="conList" style="margin-top:12px" data-dyn></div>
  <div id="termWrap" class="hide">
    <div class="tbar"><div id="conInfo" data-dyn></div>
    <div class="tbtns">
      <button class="btn" id="conFontM">A−</button><button class="btn" id="conFontP">A+</button>
      <button class="btn" id="conSel"><span>☰</span> <span id="conSelT" data-dyn>Select text</span></button>
      <button class="btn" id="conAll"><span>⧉</span> Copy all</button>
      <button class="btn" id="conFull"><span>⛶</span> <span id="conFullT" data-dyn>Fullscreen</span></button>
    </div></div>
    <div class="tstage"><div id="term" data-dyn></div><pre id="selView" class="log hide"></pre></div>
    <div class="ig" style="margin-top:8px"><input id="conLine" placeholder="Type or paste a command, then Send" autocapitalize="off" autocorrect="off" autocomplete="off" spellcheck="false"><button id="conSend">Send</button></div>
    <div class="keys">
      <button class="btn" data-k="ctrlc">Ctrl+C</button><button class="btn" data-k="ctrld">Ctrl+D</button>
      <button class="btn" data-k="tab">Tab</button><button class="btn" data-k="esc">Esc</button>
      <button class="btn" data-k="up">↑</button><button class="btn" data-k="down">↓</button>
      <button class="btn" data-k="left">←</button><button class="btn" data-k="right">→</button>
      <button class="btn" id="conCopy">Copy</button><button class="btn" id="conPaste">Paste</button>
    </div>
    <div class="chips" id="snips" data-dyn></div>
    <div class="keys">
      <button class="btn" id="conSnip">＋ Save command</button><button class="btn" id="conRec"><span id="conRecT" data-dyn>● Record</span></button><button class="btn" id="conClear">Clear</button>
    </div>
    <div class="keys">
      <button class="btn" id="conReco">Reconnect</button><button class="btn bad" id="conClose">Close console</button>
    </div>
  </div>
</section>

<section id="p-system" class="pg hide">
  <div id="sysTabs" data-dyn></div>
  <div id="sysBody"></div>
</section>

<section id="p-files" class="pg hide">
  <div class="crumb" id="crumb" data-dyn></div>
  <div class="quota" id="quota" data-dyn></div>
  <input class="tin" id="fileQ" placeholder="Filter files and folders…" autocapitalize="off" autocorrect="off" spellcheck="false">
  <a class="lnk" id="hereCon"><svg class="fi" style="fill:var(--blue);vertical-align:-6px"><use href="#i-list"/></svg> Open Bash console here</a>
  <h2 class="h">Directories</h2>
  <div class="ig"><input id="ndir" placeholder="Enter new directory name"><button id="ndirB">New directory</button></div>
  <div class="list" id="dirList" data-dyn></div>
  <h2 class="h">Files</h2>
  <div class="ig"><input id="nfile" placeholder="Enter new file name, eg hello.py"><button id="nfileB">New file</button></div>
  <div class="list" id="fileList" data-dyn></div>
  <div>
    <span class="yel" id="ulB"><svg><use href="#i-up"/></svg> Upload a file</span>
    <input type="file" id="ulIn" class="hide" multiple>
    <div id="ulSt" style="color:var(--mut);margin-top:8px" data-dyn></div>
  </div>
</section>

<section id="p-edit" class="pg hide">
  <div class="crumb" id="edPath" data-dyn></div>
  <div class="edbar">
    <button class="btn pri" id="edSave">Save</button><button class="btn grn hide" id="edRun">▶ Run</button><button class="btn" id="edClose">Close</button>
    <button class="btn" id="edFm">A−</button><button class="btn" id="edFp">A+</button><button class="btn" id="edWrap">Wrap</button>
    <span id="edSt" style="color:var(--mut)" data-dyn></span><span id="edPos" data-dyn></span>
  </div>
  <textarea class="ed" id="edText" spellcheck="false" autocapitalize="off" autocorrect="off"></textarea>
</section>

<section id="p-web" class="pg hide">
  <h2 class="h">Web apps</h2>
  <div id="webBody" data-dyn></div>
</section>

<section id="p-tasks" class="pg hide">
  <div id="tasksTabs" data-dyn></div>
  <div id="tasksBots">
  <h2 class="h">Always-on tasks</h2>
  <div id="learnTaskStatus" data-dyn></div>
  <div id="taskList" data-dyn></div>
  <h2 class="h">Add a new task</h2>
  <div style="display:grid;gap:10px">
    <input class="tin" id="tn" placeholder="Name, eg defeqov">
    <input class="tin" id="tc" placeholder="Folder, eg defeqov_host">
    <input class="tin" id="tm" placeholder="Command, eg ./venv/bin/python bot.py">
    <button class="btn pri" id="tAdd" style="justify-self:start">Create</button>
  </div>
  <div id="logBox" class="hide">
    <h2 class="h" id="logTitle" data-dyn></h2>
    <button class="btn" id="logRef" style="margin-bottom:10px">Refresh</button>
    <pre class="log" id="logPre"></pre>
  </div>
  </div>
  <div id="cronMain" class="hide"></div>
</section>

<section id="p-net" class="pg hide">
  <h2 class="h">Network</h2>
  <div class="tiles" id="netTiles" data-dyn></div>
  <p class="row" style="margin-top:8px"><a class="lnk" id="ipRe">Detect again</a></p>
  <h2 class="h">Domain settings</h2>
  <p class="hint">New web apps get an address like name.base-domain. Leave empty to use the free automatic domain.</p>
  <div class="ig"><input id="baseIn" placeholder="example.com" autocapitalize="off" autocorrect="off" spellcheck="false"><button id="baseSave">Save</button></div>
  <p><a class="lnk" id="baseAuto">Use automatic</a></p>
  <h2 class="h">Apps and ports</h2>
  <p class="hint">Ports are assigned automatically. Apps listen only on 127.0.0.1 and Caddy publishes them over HTTPS on ports 80/443.</p>
  <div id="netApps" class="tbw" data-dyn></div>
  <h2 class="h">Listening ports</h2>
  <input class="tin" id="portQ" placeholder="Filter ports, addresses, processes…" autocapitalize="off" style="margin-bottom:10px">
  <div id="netListen" class="tbw" data-dyn></div>
  <h2 class="h">Firewall (UFW)</h2>
  <div id="fwMain" data-dyn></div>
</section>


<section id="p-remote" class="pg hide">
  <div class="tabs" id="raiTabs"></div>
  <div id="raiBody"></div>
</section>
<section id="p-account" class="pg hide">
  <div id="accTabs" data-dyn></div>
  <div id="accMain">
  <h2 class="h">Account</h2>
  <div class="tiles" id="accInfo" data-dyn></div>
  <h2 class="h">Change password</h2>
  <div style="display:grid;gap:10px;max-width:420px">
    <input class="tin" id="pwOld" type="password" placeholder="Current password" autocomplete="current-password">
    <input class="tin" id="pwNew" type="password" placeholder="New password (min 10 characters)" autocomplete="new-password">
    <input class="tin" id="pwNew2" type="password" placeholder="Repeat new password" autocomplete="new-password">
    <button class="btn pri" id="pwSave" style="justify-self:start">Change password</button>
  </div>
  <div id="pwMsg" class="hide" data-dyn></div>
  </div>
  <div id="accSec" class="hide" data-dyn></div>
  <div id="accAi" class="hide" data-dyn></div>
</section>

<section id="p-drive" class="pg hide"><div id="drvMain" data-dyn></div></section>

<section id="p-help" class="pg hide">
  <h2 class="h">Help</h2>
  <ol class="hl" id="helpBody" data-dyn></ol>
</section>

</main>
<footer>ALITA SYSTEMS · DEFEQOV PANEL</footer>
</div>
</div>
<nav id="bnav">
  <a href="#/" data-r="dash"><svg><use href="#i-dash"/></svg><span>Dashboard</span></a>
  <a href="#/consoles" data-r="consoles"><svg><use href="#i-term"/></svg><span>Consoles</span></a>
  <a href="#/files" data-r="files"><svg><use href="#i-folder"/></svg><span>Files</span></a>
  <a href="#/web" data-r="web"><svg><use href="#i-globe"/></svg><span>Web</span></a>
  <a href="#/tasks" data-r="tasks"><svg><use href="#i-bolt"/></svg><span>Tasks</span></a>
</nav>

<script src="https://cdn.jsdelivr.net/npm/xterm@5.3.0/lib/xterm.js" defer></script>
<script src="https://cdn.jsdelivr.net/npm/xterm-addon-fit@0.8.0/lib/xterm-addon-fit.js" defer></script>
<script>
/* ═════════ i18n: EN / RU / TG ═════════ */
const I={
en:{
"e.outside":"Path is outside the allowed folder","e.no_bot":"Task not found","e.auth":"Sign in required","e.too_many":"Too many attempts. Try again later.","e.bad_pw":"Wrong password","e.not_dir":"Not a directory","e.no_file":"File not found","e.too_big_2":"File is larger than 2 MB","e.not_text":"Not a text file","e.is_dir":"This is a directory","e.bad_name":"Invalid name","e.exists":"This name already exists","e.no_root_del":"The home directory cannot be deleted","e.not_zip":"Not a zip file","e.bad_path":"Invalid path or name","e.too_big_200":"File is larger than 200 MB","e.bot_name":"Name: letters, digits, _ or - (up to 32), must not start with web_","e.web_name":"Name: letters, digits, _ or - (up to 32)","e.cmd_empty":"Command is empty","e.no_folder":"Folder does not exist","e.bot_exists":"A task with this name already exists","e.bad_action":"Invalid action","e.no_web":"Web app not found","e.web_exists":"A web app with this name already exists","e.bad_kind":"Invalid type","e.bad_domain":"Invalid domain (e.g. app.duckdns.org)","e.domain_used":"This domain is already in use","e.no_src":"Source folder does not exist","e.bad_module":"Module must look like name:object, e.g. app:app","e.cmd_needed":"Command is required","e.bad_venv":"Invalid virtualenv path","e.port_needed":"Port is required (e.g. 8080)","e.port_bad":"Invalid or busy port","e.bad_auth":"Username: letters/digits; password at least 6 characters","e.hash_fail":"caddy hash-password failed","e.bad_url":"Invalid URL (e.g. /static)","e.caddy":"Caddy rejected the configuration","e.caddy_unreach":"Caddy admin API is not reachable","e.sites_dir":"Cannot write to the sites folder — run the one-time setup","Invalid input":"Invalid input",
"uptime.d":"d","uptime.h":"h","e.too_many_consoles":"Console limit reached — close one first","e.no_console":"Console not found","e.bad_env":"Environment variables must look like KEY=value (one per line)","e.busy":"A build is already running for this app","e.no_ip":"Cannot detect the server's public IP. Enter a custom domain in Advanced options or set a base domain on the Network page.","e.bad_old_pw":"Current password is wrong","e.pw_short":"New password must have at least 10 characters","e.move_inside":"Cannot move or copy a folder into itself","help.1":"Files: upload or create your code in your home folder and edit it with the built-in editor.","help.2":"Consoles: open Bash or Python 3 consoles. They keep running when you leave the page, so you can come back to them.","help.3":"Web: create a web app, choose Flask/Django (WSGI) or FastAPI (ASGI), then enter the source folder and the module (for example main:app).","help.4":"The panel picks a free port and gives your app a free HTTPS address automatically. Later you can add your own domain: point its DNS A record to this server.","help.5":"Press Create virtualenv & install requirements to build the virtualenv and install requirements.txt, then press Reload.","help.6":"Tasks: run bots and workers 24/7. They are restarted automatically if they crash.","help.7":"If a site does not open: read the Log files section and make sure ports 80 and 443 are open in your VPS firewall.","help.8":"Use a strong password. Anyone who logs in to this panel can run commands on the server."
},
ru:{
"e.outside":"Путь вне разрешённой папки","e.no_bot":"Задача не найдена","e.auth":"Требуется вход","e.too_many":"Слишком много попыток. Повторите позже.","e.bad_pw":"Неверный пароль","e.not_dir":"Это не папка","e.no_file":"Файл не найден","e.too_big_2":"Файл больше 2 МБ","e.not_text":"Это не текстовый файл","e.is_dir":"Это папка","e.bad_name":"Недопустимое имя","e.exists":"Такое имя уже есть","e.no_root_del":"Домашнюю папку удалить нельзя","e.not_zip":"Это не zip-файл","e.bad_path":"Недопустимый путь или имя","e.too_big_200":"Файл больше 200 МБ","e.bot_name":"Имя: буквы, цифры, _ или - (до 32), не начинать с web_","e.web_name":"Имя: буквы, цифры, _ или - (до 32)","e.cmd_empty":"Команда пуста","e.no_folder":"Папка не существует","e.bot_exists":"Задача с таким именем уже есть","e.bad_action":"Недопустимое действие","e.no_web":"Веб-приложение не найдено","e.web_exists":"Веб-приложение с таким именем уже есть","e.bad_kind":"Недопустимый тип","e.bad_domain":"Неверный домен (напр. app.duckdns.org)","e.domain_used":"Этот домен уже используется","e.no_src":"Папка с кодом не существует","e.bad_module":"Модуль должен быть вида имя:объект, напр. app:app","e.cmd_needed":"Нужна команда","e.bad_venv":"Неверный путь к virtualenv","e.port_needed":"Нужен порт (напр. 8080)","e.port_bad":"Неверный или занятый порт","e.bad_auth":"Логин: буквы/цифры; пароль не короче 6 символов","e.hash_fail":"caddy hash-password не выполнился","e.bad_url":"Неверный URL (напр. /static)","e.caddy":"Caddy отклонил конфигурацию","e.caddy_unreach":"API управления Caddy недоступен","e.sites_dir":"Нельзя записать в папку сайтов — выполните разовую настройку","Invalid input":"Неверные данные",
"uptime.d":"д","uptime.h":"ч",
"Dashboard":"Панель","Consoles":"Консоли","Files":"Файлы","Web":"Веб","Tasks":"Задачи","Log out":"Выйти","Password":"Пароль","Log in":"Войти",
"CPU":"ЦП","RAM":"ОЗУ","Disk":"Диск","Uptime":"Время работы","bytes":"байт","KB":"КБ","MB":"МБ","GB":"ГБ",
"Always-on tasks":"Постоянные задачи","Web apps":"Веб-приложения","No tasks yet.":"Других задач пока нет.","No additional tasks yet.":"Других задач пока нет.","Add one":"Добавить","No web apps yet.":"Веб-приложений пока нет.",
"running":"работает","stopped":"остановлена","not responding":"не отвечает","disabled":"отключено",
"Start a new console:":"Новая консоль:","Bash console":"Консоль Bash","Python 3 console":"Консоль Python 3",
"Type or paste a command, then Send":"Введите или вставьте команду и нажмите «Отправить»","Send":"Отправить","Paste":"Вставить","Reconnect":"Переподключить","Close console":"Закрыть консоль",
"[connection closed — press Reconnect]":"[соединение закрыто — нажмите «Переподключить»]","[could not connect — is the websockets package installed on the server?]":"[не удалось подключиться — установлен ли пакет websockets на сервере?]","Paste text here:":"Вставьте текст сюда:",
"Open Bash console here":"Открыть консоль Bash здесь","Directories":"Папки","Enter new directory name":"Введите имя новой папки","New directory":"Новая папка",
"Enter new file name, eg hello.py":"Введите имя нового файла, напр. hello.py","New file":"Новый файл","Upload a file":"Загрузить файл","200MiB maximum size":"Максимум 200 МиБ",
"(no directories)":"(папок нет)","(no files)":"(файлов нет)","{0}% full – {1} of {2} disk":"Занято {0}% — {1} из {2}",
"Extract {0} here?":"Распаковать {0} сюда?","New name:":"Новое имя:","Delete {0}?":"Удалить {0}?","Delete {0}/ and everything inside it?":"Удалить {0}/ со всем содержимым?","Uploading {0} … {1}%":"Загрузка {0} … {1}%",
"Save":"Сохранить","Close":"Закрыть","Saved {0}":"Сохранено {0}","Refresh":"Обновить",
"Name, eg defeqov":"Имя, напр. defeqov","Folder, eg defeqov_host":"Папка, напр. defeqov_host","Command, eg ./venv/bin/python bot.py":"Команда, напр. ./venv/bin/python bot.py","Create":"Создать","Add a new task":"Добавить задачу",
"Start":"Запустить","Stop":"Остановить","Restart":"Перезапустить","Log":"Лог","Auto-restart: ON":"Автоперезапуск: ВКЛ","Auto-restart: OFF":"Автоперезапуск: ВЫКЛ","Edit":"Изменить","Delete":"Удалить",
"always-on":"постоянная","manual":"ручная","Remove task {0}? (files stay)":"Убрать задачу {0}? (файлы останутся)","Log: {0}":"Лог: {0}","(empty)":"(пусто)","Folder:":"Папка:","Command:":"Команда:",
"Add a new web app":"Добавить веб-приложение","Name":"Имя","e.g. {0}":"напр. {0}","Your web app address":"Адрес вашего приложения","Framework":"Фреймворк",
"Source code directory (relative to home)":"Папка с кодом (от домашней папки)","WSGI / ASGI module":"Модуль WSGI / ASGI","Flask: app:app · Django: myproject.wsgi:application · FastAPI: main:app":"Flask: app:app · Django: myproject.wsgi:application · FastAPI: main:app",
"Virtualenv (optional, relative to home)":"Virtualenv (необязательно, от домашней папки)","Command ({port} = assigned port)":"Команда ({port} = выданный порт)","Port (empty = automatic)":"Порт (пусто = автоматически)","Port of the running app":"Порт запущенного приложения",
"Advanced options":"Дополнительно","Custom domain (optional)":"Свой домен (необязательно)","Domain":"Домен","Enter a custom domain in Advanced options":"Укажите свой домен в «Дополнительно»",
"Python WSGI (Flask, Django)":"Python WSGI (Flask, Django)","Python ASGI (FastAPI)":"Python ASGI (FastAPI)","Manual: existing local port":"Вручную: уже работающий порт","Custom command":"Своя команда","Static files only":"Только статические файлы",
"Configuration for":"Настройки для","Reload":"Перезагрузка","Reload {0}":"Перезагрузить {0}","Code":"Код","Static files":"Статические файлы","URL, eg /static":"URL, напр. /static","Directory, eg defeqov/static":"Папка, напр. defeqov/static","Add":"Добавить","(none)":"(нет)",
"Security":"Безопасность","HTTPS certificate: automatic (Let's Encrypt via Caddy).":"HTTPS-сертификат: автоматически (Let's Encrypt через Caddy).","Password protection":"Защита паролем","enabled ({0})":"включена ({0})","Username":"Логин","Password (min 6 characters)":"Пароль (мин. 6 символов)","Enable":"Включить","Update":"Обновить","Remove":"Убрать",
"Log files":"Файлы логов","Disable":"Отключить","Temporarily turn this site off.":"Временно отключить этот сайт.","Disable webapp":"Отключить приложение","Enable webapp":"Включить приложение","Removes the web app from the internet. Your code stays.":"Убирает приложение из интернета. Ваш код останется.","Delete this web app? (code stays)":"Удалить это веб-приложение? (код останется)",
"Saved and reloaded ✔":"Сохранено и перезагружено ✔","Reloaded ✔":"Перезагружено ✔","Static mapping added ✔":"Статический путь добавлен ✔","Password protection enabled ✔":"Защита паролем включена ✔","Password protection removed":"Защита паролем убрана","Disabled":"Отключено","Enabled ✔":"Включено ✔",
"One-time setup needed":"Нужна разовая настройка","Connect Caddy to the panel: run this single command as root over SSH, then reload this page:":"Подключите Caddy к панели: выполните одну команду от root по SSH и обновите страницу:","Copy":"Копировать","Copied ✔":"Скопировано ✔","Web app not found.":"Веб-приложение не найдено.","No web apps yet.":"Веб-приложений пока нет.",
"The address is created automatically from the name. HTTPS is issued automatically. A custom domain must point to this server (DNS A record).":"Адрес создаётся автоматически из имени, HTTPS выдаётся автоматически. Свой домен должен указывать на этот сервер (DNS A-запись).",
"not responding · ":"не отвечает · ","Language":"Язык","e.too_many_consoles":"Достигнут лимит консолей — сначала закройте одну","e.no_console":"Консоль не найдена","e.bad_env":"Переменные окружения должны быть вида KEY=value (по одной в строке)","e.busy":"Для этого приложения уже идёт сборка","e.no_ip":"Не удалось определить публичный IP сервера. Укажите свой домен в «Дополнительно» или задайте базовый домен на странице «Сеть».","e.bad_old_pw":"Текущий пароль неверен","e.pw_short":"Новый пароль — минимум 10 символов","e.move_inside":"Нельзя переместить или скопировать папку внутрь самой себя","Network":"Сеть","Account":"Аккаунт","Help":"Помощь","Switch theme":"Сменить тему","No consoles yet.":"Консолей пока нет.","Open":"Открыть","exited":"завершена","processes":"процессов","[process exited]":"[процесс завершён]","[could not connect to the console]":"[не удалось подключиться к консоли]","Server":"Сервер","Detect again":"Определить заново","Move":"Переместить","Rename":"Переименовать","Download":"Скачать","Extract":"Распаковать","Move {0} to folder (relative to home):":"Переместить {0} в папку (от домашней):","Copy {0} to folder (relative to home):":"Копировать {0} в папку (от домашней):","Environment variables (KEY=value, one per line)":"Переменные окружения (KEY=value, по одной в строке)","Virtualenv & packages":"Virtualenv и пакеты","Create virtualenv & install requirements":"Создать virtualenv и установить requirements","Creates the virtualenv, installs requirements.txt and gunicorn/uvicorn, then restarts the app.":"Создаёт virtualenv, устанавливает requirements.txt и gunicorn/uvicorn, затем перезапускает приложение.","building…":"сборка…","Build started — watch the log":"Сборка запущена — смотрите лог","Build finished — check the log below":"Сборка завершена — проверьте лог ниже","Created ✔":"Создано ✔","Open site":"Открыть сайт","DNS ✔":"DNS ✔","DNS: not found yet":"DNS: пока не найден","DNS: points elsewhere ({0})":"DNS: указывает на другой адрес ({0})","Point the DNS A record of {0} to {1}, then press Reload.":"Укажите DNS A-запись {0} на {1}, затем нажмите «Перезагрузка».","Server IP":"IP сервера","Base domain":"Базовый домен","Panel address":"Адрес панели","Caddy (HTTPS)":"Caddy (HTTPS)","connected":"подключён","not connected":"не подключён","Automatic domain":"Автоматический домен","Domain settings":"Настройки доменов","New web apps get an address like name.base-domain. Leave empty to use the free automatic domain.":"Новые веб-приложения получают адрес вида имя.базовый-домен. Оставьте пустым, чтобы использовать бесплатный автоматический домен.","Use automatic":"Использовать автоматический","Saved ✔":"Сохранено ✔","Apps and ports":"Приложения и порты","Ports are assigned automatically. Apps listen only on 127.0.0.1 and Caddy publishes them over HTTPS on ports 80/443.":"Порты назначаются автоматически. Приложения слушают только 127.0.0.1, а Caddy публикует их по HTTPS на портах 80/443.","Listening ports":"Открытые порты","Port":"Порт","Type":"Тип","Status":"Статус","Process":"Процесс","Address":"Адрес","App":"Приложение","listening":"слушает","not listening":"не слушает","User":"Пользователь","Home directory":"Домашняя папка","Hostname":"Имя хоста","Panel version":"Версия панели","Change password":"Сменить пароль","Current password":"Текущий пароль","New password (min 10 characters)":"Новый пароль (мин. 10 символов)","Repeat new password":"Повторите новый пароль","Passwords do not match":"Пароли не совпадают","Password changed ✔":"Пароль изменён ✔","help.1":"Файлы: загружайте или создавайте код в домашней папке и редактируйте его во встроенном редакторе.","help.2":"Консоли: открывайте консоли Bash или Python 3. Они продолжают работать, когда вы уходите со страницы, и к ним можно вернуться.","help.3":"Веб: создайте веб-приложение, выберите Flask/Django (WSGI) или FastAPI (ASGI), затем укажите папку с кодом и модуль (например main:app).","help.4":"Панель сама выбирает свободный порт и выдаёт приложению бесплатный HTTPS-адрес. Позже можно добавить свой домен: направьте его DNS A-запись на этот сервер.","help.5":"Нажмите «Создать virtualenv и установить requirements», чтобы создать virtualenv и установить requirements.txt, затем нажмите «Перезагрузка».","help.6":"Задачи: запускайте ботов и воркеров 24/7. Если они упадут, то перезапустятся автоматически.","help.7":"Если сайт не открывается: прочитайте раздел «Файлы логов» и убедитесь, что порты 80 и 443 открыты в файрволе VPS.","help.8":"Используйте надёжный пароль. Любой, кто войдёт в эту панель, сможет выполнять команды на сервере."
},
tg:{
"e.outside":"Роҳ берун аз папкаи иҷозатдода аст","e.no_bot":"Вазифа ёфт нашуд","e.auth":"Вуруд лозим аст","e.too_many":"Кӯшишҳо аз ҳад зиёд. Баъдтар кӯшиш кунед.","e.bad_pw":"Парол нодуруст аст","e.not_dir":"Ин папка нест","e.no_file":"Файл ёфт нашуд","e.too_big_2":"Файл аз 2 МБ калон аст","e.not_text":"Файли матнӣ нест","e.is_dir":"Ин папка аст","e.bad_name":"Ном нодуруст аст","e.exists":"Чунин ном аллакай ҳаст","e.no_root_del":"Папкаи асосиро нест кардан мумкин нест","e.not_zip":"Ин файли zip нест","e.bad_path":"Роҳ ё ном нодуруст аст","e.too_big_200":"Файл аз 200 МБ калон аст","e.bot_name":"Ном: ҳарф, рақам, _ ё - (то 32), бо web_ оғоз нашавад","e.web_name":"Ном: ҳарф, рақам, _ ё - (то 32)","e.cmd_empty":"Фармон холӣ аст","e.no_folder":"Чунин папка нест","e.bot_exists":"Чунин вазифа аллакай ҳаст","e.bad_action":"Амал нодуруст аст","e.no_web":"Барномаи веб ёфт нашуд","e.web_exists":"Чунин барномаи веб аллакай ҳаст","e.bad_kind":"Намуд нодуруст аст","e.bad_domain":"Домен нодуруст (масалан app.duckdns.org)","e.domain_used":"Ин домен аллакай истифода мешавад","e.no_src":"Папкаи код нест","e.bad_module":"Модул бояд ном:объект бошад, масалан app:app","e.cmd_needed":"Фармон лозим аст","e.bad_venv":"Роҳи virtualenv нодуруст аст","e.port_needed":"Порт лозим аст (масалан 8080)","e.port_bad":"Порт нодуруст ё банд аст","e.bad_auth":"Логин: ҳарф/рақам; парол камаш 6 аломат","e.hash_fail":"caddy hash-password иҷро нашуд","e.bad_url":"URL нодуруст (масалан /static)","e.caddy":"Caddy танзимро қабул накард","e.caddy_unreach":"Admin API-и Caddy дастнорас аст","e.sites_dir":"Ба папкаи сайтҳо навишта намешавад — танзими як маротибаро иҷро кунед","Invalid input":"Маълумоти нодуруст",
"uptime.d":"р","uptime.h":"с",
"Dashboard":"Панел","Consoles":"Консолҳо","Files":"Файлҳо","Web":"Веб","Tasks":"Вазифаҳо","Log out":"Баромадан","Password":"Парол","Log in":"Ворид шудан",
"CPU":"CPU","RAM":"RAM","Disk":"Диск","Uptime":"Вақти кор","bytes":"байт","KB":"КБ","MB":"МБ","GB":"ГБ",
"Always-on tasks":"Вазифаҳои доимӣ","Web apps":"Барномаҳои веб","No tasks yet.":"Вазифаи иловагӣ ҳоло нест.","No additional tasks yet.":"Вазифаи иловагӣ ҳоло нест.","Add one":"Илова кунед","No web apps yet.":"Ҳоло барномаи веб нест.",
"running":"кор мекунад","stopped":"хомӯш","not responding":"ҷавоб намедиҳад","disabled":"ғайрифаъол",
"Start a new console:":"Консоли нав:","Bash console":"Консоли Bash","Python 3 console":"Консоли Python 3",
"Type or paste a command, then Send":"Фармонро нависед ё гузоред, баъд «Фиристодан»-ро пахш кунед","Send":"Фиристодан","Paste":"Гузоштан","Reconnect":"Аз нав пайваст кардан","Close console":"Бастани консол",
"[connection closed — press Reconnect]":"[пайвастшавӣ қатъ шуд — «Аз нав пайваст кардан»-ро пахш кунед]","[could not connect — is the websockets package installed on the server?]":"[пайваст нашуд — оё бастаи websockets дар сервер насб шудааст?]","Paste text here:":"Матнро дар ин ҷо гузоред:",
"Open Bash console here":"Консоли Bash-ро дар ин ҷо кушоед","Directories":"Папкаҳо","Enter new directory name":"Номи папкаи навро нависед","New directory":"Папкаи нав",
"Enter new file name, eg hello.py":"Номи файли навро нависед, масалан hello.py","New file":"Файли нав","Upload a file":"Боркунии файл","200MiB maximum size":"Ҳадди аксар 200 МБ",
"(no directories)":"(папка нест)","(no files)":"(файл нест)","{0}% full – {1} of {2} disk":"Пур аст {0}% — {1} аз {2}",
"Extract {0} here?":"{0}-ро дар ин ҷо кушоем?","New name:":"Номи нав:","Delete {0}?":"{0} нест шавад?","Delete {0}/ and everything inside it?":"{0}/ бо ҳамаи таркибаш нест шавад?","Uploading {0} … {1}%":"Боркунӣ {0} … {1}%",
"Save":"Захира кардан","Close":"Пӯшидан","Saved {0}":"Захира шуд {0}","Refresh":"Нав кардан",
"Name, eg defeqov":"Ном, масалан defeqov","Folder, eg defeqov_host":"Папка, масалан defeqov_host","Command, eg ./venv/bin/python bot.py":"Фармон, масалан ./venv/bin/python bot.py","Create":"Сохтан","Add a new task":"Илова кардани вазифа",
"Start":"Оғоз","Stop":"Истодан","Restart":"Аз нав оғоз","Log":"Лог","Auto-restart: ON":"Худбахуд оғоз: ФАЪОЛ","Auto-restart: OFF":"Худбахуд оғоз: ҒАЙРИФАЪОЛ","Edit":"Таҳрир","Delete":"Нест кардан",
"always-on":"доимӣ","manual":"дастӣ","Remove task {0}? (files stay)":"Вазифаи {0} хориҷ шавад? (файлҳо мемонанд)","Log: {0}":"Лог: {0}","(empty)":"(холӣ)","Folder:":"Папка:","Command:":"Фармон:",
"Add a new web app":"Илова кардани барномаи веб","Name":"Ном","e.g. {0}":"масалан {0}","Your web app address":"Суроғаи барномаи шумо","Framework":"Фреймворк",
"Source code directory (relative to home)":"Папкаи код (аз папкаи хонагӣ)","WSGI / ASGI module":"Модули WSGI / ASGI","Flask: app:app · Django: myproject.wsgi:application · FastAPI: main:app":"Flask: app:app · Django: myproject.wsgi:application · FastAPI: main:app",
"Virtualenv (optional, relative to home)":"Virtualenv (ихтиёрӣ, аз папкаи хонагӣ)","Command ({port} = assigned port)":"Фармон ({port} = порти додашуда)","Port (empty = automatic)":"Порт (холӣ = худкор)","Port of the running app":"Порти барномаи фаъол",
"Advanced options":"Имконоти иловагӣ","Custom domain (optional)":"Домени худӣ (ихтиёрӣ)","Domain":"Домен","Enter a custom domain in Advanced options":"Домени худро дар «Имконоти иловагӣ» нависед",
"Python WSGI (Flask, Django)":"Python WSGI (Flask, Django)","Python ASGI (FastAPI)":"Python ASGI (FastAPI)","Manual: existing local port":"Дастӣ: порти мавҷуда","Custom command":"Фармони худӣ","Static files only":"Танҳо файлҳои статикӣ",
"Configuration for":"Танзимот барои","Reload":"Аз нав боркунӣ","Reload {0}":"{0}-ро аз нав бор кунед","Code":"Код","Static files":"Файлҳои статикӣ","URL, eg /static":"URL, масалан /static","Directory, eg defeqov/static":"Папка, масалан defeqov/static","Add":"Илова","(none)":"(нест)",
"Security":"Амният","HTTPS certificate: automatic (Let's Encrypt via Caddy).":"Сертификати HTTPS: худкор (Let's Encrypt тавассути Caddy).","Password protection":"Ҳимояи парол","enabled ({0})":"фаъол ({0})","Username":"Логин","Password (min 6 characters)":"Парол (камаш 6 аломат)","Enable":"Фаъол кардан","Update":"Нав кардан","Remove":"Хориҷ кардан",
"Log files":"Файлҳои лог","Disable":"Ғайрифаъол кардан","Temporarily turn this site off.":"Ин сайтро муваққатан хомӯш кунед.","Disable webapp":"Ғайрифаъол кардани барнома","Enable webapp":"Фаъол кардани барнома","Removes the web app from the internet. Your code stays.":"Барномаро аз интернет мебардорад. Коди шумо мемонад.","Delete this web app? (code stays)":"Ин барномаи веб нест шавад? (код мемонад)",
"Saved and reloaded ✔":"Захира ва аз нав бор шуд ✔","Reloaded ✔":"Аз нав бор шуд ✔","Static mapping added ✔":"Роҳи статикӣ илова шуд ✔","Password protection enabled ✔":"Ҳимояи парол фаъол шуд ✔","Password protection removed":"Ҳимояи парол хориҷ шуд","Disabled":"Ғайрифаъол шуд","Enabled ✔":"Фаъол шуд ✔",
"One-time setup needed":"Танзими як маротиба лозим аст","Connect Caddy to the panel: run this single command as root over SSH, then reload this page:":"Caddy-ро ба панел пайваст кунед: як фармонро ҳамчун root дар SSH иҷро кунед, баъд саҳифаро нав кунед:","Copy":"Нусха","Copied ✔":"Нусха шуд ✔","Web app not found.":"Барномаи веб ёфт нашуд.",
"The address is created automatically from the name. HTTPS is issued automatically. A custom domain must point to this server (DNS A record).":"Суроға аз ном худкор сохта мешавад, HTTPS худкор мегирад. Домени худӣ бояд ба ин сервер нигаронида шавад (сабти DNS A).",
"Language":"Забон","e.too_many_consoles":"Ҳадди консолҳо расид — аввал яктоашро бибандед","e.no_console":"Консол ёфт нашуд","e.bad_env":"Тағйирёбандаҳои муҳит бояд намуди KEY=value дошта бошанд (дар ҳар сатр яктогӣ)","e.busy":"Барои ин барнома аллакай сохтан (build) идома дорад","e.no_ip":"IP-и ҷамъиятии сервер муайян нашуд. Домени худро дар «Имконоти иловагӣ» нависед ё домени асосиро дар саҳифаи «Шабака» таъин кунед.","e.bad_old_pw":"Пароли ҷорӣ нодуруст аст","e.pw_short":"Пароли нав бояд камаш 10 аломат дошта бошад","e.move_inside":"Папкаро ба дохили худаш интиқол додан ё нусха кардан мумкин нест","Network":"Шабака","Account":"Ҳисоб","Help":"Кумак","Switch theme":"Иваз кардани мавзӯъ","No consoles yet.":"Ҳоло консол нест.","Open":"Кушодан","exited":"анҷом ёфт","processes":"раванд","[process exited]":"[раванд анҷом ёфт]","[could not connect to the console]":"[ба консол пайваст нашуд]","Server":"Сервер","Detect again":"Аз нав муайян кардан","Move":"Интиқол","Rename":"Тағйири ном","Download":"Зеркашӣ","Extract":"Кушодани архив","Move {0} to folder (relative to home):":"{0}-ро ба папка интиқол диҳед (аз папкаи хонагӣ):","Copy {0} to folder (relative to home):":"{0}-ро ба папка нусха кунед (аз папкаи хонагӣ):","Environment variables (KEY=value, one per line)":"Тағйирёбандаҳои муҳит (KEY=value, дар ҳар сатр яктогӣ)","Virtualenv & packages":"Virtualenv ва пакетҳо","Create virtualenv & install requirements":"Сохтани virtualenv ва насби requirements","Creates the virtualenv, installs requirements.txt and gunicorn/uvicorn, then restarts the app.":"Virtualenv месозад, requirements.txt ва gunicorn/uvicorn насб мекунад, баъд барномаро аз нав оғоз мекунад.","building…":"сохта истодааст…","Build started — watch the log":"Сохтан оғоз шуд — логро бинед","Build finished — check the log below":"Сохтан тамом шуд — логро дар поён санҷед","Created ✔":"Сохта шуд ✔","Open site":"Кушодани сайт","DNS ✔":"DNS ✔","DNS: not found yet":"DNS: ҳоло ёфт нашуд","DNS: points elsewhere ({0})":"DNS: ба суроғаи дигар ишора мекунад ({0})","Point the DNS A record of {0} to {1}, then press Reload.":"Сабти DNS A-и {0}-ро ба {1} нигаронед, баъд «Аз нав боркунӣ»-ро пахш кунед.","Server IP":"IP-и сервер","Base domain":"Домени асосӣ","Panel address":"Суроғаи панел","Caddy (HTTPS)":"Caddy (HTTPS)","connected":"пайваст аст","not connected":"пайваст нест","Automatic domain":"Домени худкор","Domain settings":"Танзимоти доменҳо","New web apps get an address like name.base-domain. Leave empty to use the free automatic domain.":"Барномаҳои нави веб суроғаи намуди ном.домени-асосӣ мегиранд. Барои истифодаи домени ройгони худкор холӣ монед.","Use automatic":"Истифодаи худкор","Saved ✔":"Захира шуд ✔","Apps and ports":"Барномаҳо ва портҳо","Ports are assigned automatically. Apps listen only on 127.0.0.1 and Caddy publishes them over HTTPS on ports 80/443.":"Портҳо худкор дода мешаванд. Барномаҳо танҳо 127.0.0.1-ро гӯш мекунанд, Caddy онҳоро тавассути HTTPS дар портҳои 80/443 нашр мекунад.","Listening ports":"Портҳои кушода","Port":"Порт","Type":"Намуд","Status":"Ҳолат","Process":"Раванд","Address":"Суроға","App":"Барнома","listening":"гӯш мекунад","not listening":"гӯш намекунад","User":"Корбар","Home directory":"Папкаи хонагӣ","Hostname":"Номи хост","Panel version":"Версияи панел","Change password":"Иваз кардани парол","Current password":"Пароли ҷорӣ","New password (min 10 characters)":"Пароли нав (камаш 10 аломат)","Repeat new password":"Пароли навро такрор кунед","Passwords do not match":"Паролҳо мувофиқ нестанд","Password changed ✔":"Парол иваз шуд ✔","help.1":"Файлҳо: кодатонро дар папкаи хонагӣ боргузорӣ ё эҷод кунед ва бо таҳриргари дарунсохт таҳрир намоед.","help.2":"Консолҳо: консоли Bash ё Python 3 кушоед. Онҳо ҳангоми тарк кардани саҳифа кор карданро давом медиҳанд ва шумо метавонед баргардед.","help.3":"Веб: барномаи веб созед, Flask/Django (WSGI) ё FastAPI (ASGI)-ро интихоб кунед, баъд папкаи код ва модулро (масалан main:app) нависед.","help.4":"Панел худкор порти холиро интихоб мекунад ва ба барномаи шумо суроғаи ройгони HTTPS медиҳад. Баъдтар метавонед домени худро илова кунед: сабти DNS A-и онро ба ин сервер нигаронед.","help.5":"«Сохтани virtualenv ва насби requirements»-ро пахш кунед, то virtualenv сохта шуда, requirements.txt насб шавад, баъд «Аз нав боркунӣ»-ро пахш кунед.","help.6":"Вазифаҳо: ботҳо ва кордонҳоро 24/7 кор фармоед. Агар афтанд, худкор аз нав оғоз мешаванд.","help.7":"Агар сайт кушода нашуд: қисмати «Файлҳои лог»-ро бихонед ва боварӣ ҳосил кунед, ки портҳои 80 ва 443 дар файерволи VPS кушодаанд.","help.8":"Пароли қавӣ истифода баред. Ҳар кас, ки ба ин панел ворид мешавад, дар сервер фармон иҷро карда метавонад."
}};

const X={
en:{"Welcome back":"Welcome back","Internet speed":"Internet speed","Received":"Received","Sent":"Sent","Ping":"Ping","Test speed":"Test speed","Testing…":"Testing…","Last test":"Last test","Internet":"Internet","Online":"Online","Offline":"Offline","CPU cores":"CPU cores","Load average":"Load average","Processes":"Processes","Swap":"Swap","Temperature":"Temperature","Live usage":"Live usage","Network traffic":"Network traffic","Quick access":"Quick access","All systems operational":"All systems operational","Attention needed":"Attention needed","Internet offline":"Internet offline","System status":"System status","Total traffic":"Total traffic","Manage":"Manage","Cores":"Cores","CPU frequency":"CPU frequency","Disk usage":"Disk usage","Memory":"Memory","Server":"Server","Security":"Security","Secure":"Secure","Operating system":"Operating system","e.speed_fail":"Speed test failed — the server cannot reach the internet","e.speed_busy":"A speed test is already running","Menu":"Menu","Processor":"Processor"},
ru:{"Welcome back":"С возвращением","Internet speed":"Скорость интернета","Received":"Принято","Sent":"Отправлено","Ping":"Пинг","Test speed":"Проверить скорость","Testing…":"Проверка…","Last test":"Последний тест","Internet":"Интернет","Online":"Онлайн","Offline":"Офлайн","CPU cores":"Ядра процессора","Load average":"Средняя нагрузка","Processes":"Процессы","Swap":"Подкачка","Temperature":"Температура","Live usage":"Нагрузка онлайн","Network traffic":"Сетевой трафик","Quick access":"Быстрый доступ","All systems operational":"Все системы работают","Attention needed":"Требуется внимание","Internet offline":"Нет интернета","System status":"Состояние системы","Total traffic":"Весь трафик","Manage":"Управление","Cores":"Ядра","CPU frequency":"Частота ЦП","Disk usage":"Использование диска","Memory":"Память","Server":"Сервер","Security":"Безопасность","Secure":"Защищено","Operating system":"Операционная система","e.speed_fail":"Тест скорости не удался — у сервера нет доступа в интернет","e.speed_busy":"Тест скорости уже выполняется","Menu":"Меню","Processor":"Процессор"},
tg:{"Welcome back":"Хуш омадед","Internet speed":"Суръати интернет","Received":"Қабул шуд","Sent":"Фиристода шуд","Ping":"Пинг","Test speed":"Санҷиши суръат","Testing…":"Санҷиш…","Last test":"Санҷиши охирин","Internet":"Интернет","Online":"Онлайн","Offline":"Офлайн","CPU cores":"Ядроҳои CPU","Load average":"Бори миёна","Processes":"Равандҳо","Swap":"Swap","Temperature":"Ҳарорат","Live usage":"Сарбории зинда","Network traffic":"Трафики шабака","Quick access":"Дастрасии зуд","All systems operational":"Ҳамаи системаҳо кор мекунанд","Attention needed":"Диққат лозим аст","Internet offline":"Интернет нест","System status":"Ҳолати система","Total traffic":"Трафики умумӣ","Manage":"Идора","Cores":"Ядроҳо","CPU frequency":"Басомади CPU","Disk usage":"Истифодаи диск","Memory":"Хотира","Server":"Сервер","Security":"Амният","Secure":"Бехатар","Operating system":"Системаи амалиёт","e.speed_fail":"Санҷиши суръат нашуд — сервер ба интернет дастрас нест","e.speed_busy":"Санҷиши суръат аллакай идома дорад","Menu":"Меню","Processor":"Протсессор"}};
Object.keys(X).forEach(l=>Object.assign(I[l],X[l]));
const X2={
en:{"Fullscreen":"Fullscreen","Exit fullscreen":"Exit fullscreen","Copy all":"Copy all","Select text":"Select text","Terminal":"Terminal","Clear":"Clear","Save command":"Save command","Run":"Run","Wrap":"Wrap","Discard unsaved changes?":"Discard unsaved changes?","Type a command first":"Type a command first","Line":"Ln","Col":"Col"},
ru:{"Fullscreen":"Во весь экран","Exit fullscreen":"Выйти из полноэкранного","Copy all":"Копировать всё","Select text":"Выделить текст","Terminal":"Терминал","Clear":"Очистить","Save command":"Сохранить команду","Run":"Запустить","Wrap":"Перенос","Discard unsaved changes?":"Закрыть без сохранения изменений?","Type a command first":"Сначала введите команду","Line":"Стр","Col":"Кол"},
tg:{"Fullscreen":"Экрани пурра","Exit fullscreen":"Баромадан аз экрани пурра","Copy all":"Нусхаи ҳама","Select text":"Интихоби матн","Terminal":"Терминал","Clear":"Тоза кардан","Save command":"Захираи фармон","Run":"Иҷро","Wrap":"Печонидан","Discard unsaved changes?":"Бе захира кардани тағйирот баста шавад?","Type a command first":"Аввал фармон нависед","Line":"Сатр","Col":"Сутун"}};
Object.keys(X2).forEach(l=>Object.assign(I[l],X2[l]));
const Y={
ru:{
"1. Scan the QR code with your authenticator app, or type this secret:":"1. Отсканируйте QR-код в приложении-аутентификаторе или введите этот секрет:",
"2. Enter the 6-digit code to confirm:":"2. Введите 6-значный код для подтверждения:",
"2FA enabled ✔":"2FA включена ✔",
"6-digit code or recovery code":"6-значный код или код восстановления",
"AI & activity":"ИИ и активность",
"Action":"Действие",
"Activity log":"Журнал действий",
"Add a cron job":"Добавить задание cron",
"Add a rule":"Добавить правило",
"Add a service to the list, e.g. myapp":"Добавить службу в список, например myapp",
"Add job":"Добавить задание",
"Add key":"Добавить ключ",
"Add rule":"Добавить правило",
"Added inside this site block of the Caddyfile. Invalid directives are rejected.":"Добавляется внутрь блока этого сайта в Caddyfile. Неверные директивы отклоняются.",
"Allow":"Разрешить",
"Anonymous":"Аноним",
"Backup created ✔":"Резервная копия создана ✔",
"Backups":"Резервные копии",
"Cancel":"Отмена",
"Clear the whole activity log?":"Очистить весь журнал действий?",
"Command":"Команда",
"Command, e.g. cd ~/bot && ./venv/bin/python job.py":"Команда, например cd ~/bot && ./venv/bin/python job.py",
"Commands":"Команды",
"Confirm":"Подтвердить",
"Connect ChatGPT / AI agents":"Подключение ChatGPT / ИИ-агентов",
"Console recordings":"Записи консолей",
"Containers":"Контейнеры",
"Copy it now — it will not be shown again.":"Скопируйте сейчас — повторно он показан не будет.",
"Copy prompt":"Копировать промпт",
"Copy prompt with token":"Копировать промпт с токеном",
"Copy token":"Копировать токен",
"Create an API token, give it to ChatGPT (or any agent) together with the prompt below. A \"read\" token can only view; a \"full\" token can also run commands. Every action is recorded in the activity log.":"Создайте API-токен и передайте его ChatGPT (или любому агенту) вместе с промптом ниже. Токен «read» может только смотреть, «full» — ещё и выполнять команды. Каждое действие записывается в журнал.",
"Create token":"Создать токен",
"Cron expression, e.g. 30 2 * * 1":"Выражение cron, например 30 2 * * 1",
"Cron jobs":"Задания cron",
"Custom Caddy directives (advanced, optional)":"Свои директивы Caddy (дополнительно)",
"Custom expression…":"Своё выражение…",
"Delete backup {0}?":"Удалить копию {0}?",
"Delete firewall rule #{0}?":"Удалить правило файрвола №{0}?",
"Delete this cron job?":"Удалить это задание cron?",
"Delete this recording?":"Удалить эту запись?",
"Deny":"Запретить",
"Details":"Подробности",
"Disable 2FA":"Отключить 2FA",
"Disable at boot":"Отключить автозапуск",
"Disable firewall":"Отключить файрвол",
"Disable the firewall?":"Отключить файрвол?",
"Disable webhook":"Отключить вебхук",
"Disabled jobs are stored as lines starting with #DISABLED#.":"Отключённые задания хранятся как строки, начинающиеся с #DISABLED#.",
"Docker":"Docker",
"Docker is not installed on this server.":"Docker не установлен на этом сервере.",
"Done":"Готово",
"Done ✔":"Готово ✔",
"Down":"Вниз",
"Edit cron job":"Изменить задание cron",
"Enable 2FA":"Включить 2FA",
"Enable at boot":"Включить автозапуск",
"Enable firewall":"Включить файрвол",
"Enable webhook":"Включить вебхук",
"Enter a port":"Введите порт",
"Enter your 2FA code":"Введите код 2FA",
"Every {0} minutes":"Каждые {0} минут",
"Everyone":"Все",
"Everything done through the panel or the API: who, what, when.":"Всё, что сделано через панель или API: кто, что, когда.",
"Force kill (SIGKILL) process {0} (PID {1})?":"Принудительно завершить (SIGKILL) процесс {0} (PID {1})?",
"From":"Откуда",
"From IP (optional)":"С IP (необязательно)",
"Full access":"Полный доступ",
"Git pull & reload":"Git pull и перезапуск",
"Git pull done ✔":"Git pull выполнен ✔",
"I saved them":"Я сохранил",
"KILL":"KILL",
"Keep this URL secret — anyone who knows it can trigger a deploy.":"Храните этот URL в секрете — любой, кто его знает, может запустить деплой.",
"Key added ✔":"Ключ добавлен ✔",
"Kill":"Завершить",
"Last used":"Последнее использование",
"Limit":"Лимит",
"Logs":"Логи",
"Make sure SSH (port {0}) stays allowed before enabling the firewall.":"Перед включением файрвола убедитесь, что SSH (порт {0}) разрешён.",
"No cron jobs yet.":"Заданий cron пока нет.",
"OK":"OK",
"Output":"Вывод",
"Panel":"Панель",
"Paste a public key first":"Сначала вставьте публичный ключ",
"Port or range, e.g. 8080 or 8000:8100":"Порт или диапазон, например 8080 или 8000:8100",
"Prompt for ChatGPT":"Промпт для ChatGPT",
"Public keys allowed to log in as this user":"Публичные ключи, которым разрешён вход под этим пользователем",
"Pull images":"Скачать образы",
"Raw crontab editor":"Редактор crontab (текст)",
"Read only":"Только чтение",
"Recording started":"Запись начата",
"Recording stopped":"Запись остановлена",
"Recovery codes":"Коды восстановления",
"Remove this SSH key? Make sure you still have another way to log in.":"Удалить этот SSH-ключ? Убедитесь, что у вас есть другой способ входа.",
"Restart service {0}?":"Перезапустить службу {0}?",
"Revoke this token? Anything using it will stop working.":"Отозвать этот токен? Всё, что его использует, перестанет работать.",
"Rules":"Правила",
"SSH keys":"SSH-ключи",
"Save raw crontab":"Сохранить crontab",
"Save these one-time codes somewhere safe. Each works once if you lose your phone.":"Сохраните эти одноразовые коды в надёжном месте. Каждый работает один раз, если вы потеряете телефон.",
"Schedule":"Расписание",
"Schedule and command are required":"Нужны расписание и команда",
"Search activity…":"Поиск по журналу…",
"Services":"Службы",
"Signal sent ✔":"Сигнал отправлен ✔",
"Stop (SIGTERM) process {0} (PID {1})?":"Остановить (SIGTERM) процесс {0} (PID {1})?",
"Stop and remove containers of project {0}?":"Остановить и удалить контейнеры проекта {0}?",
"Stop container {0}?":"Остановить контейнер {0}?",
"Stop service {0}?":"Остановить службу {0}?",
"System":"Система",
"The panel is not running as root and has no passwordless sudo — start/stop actions may be refused.":"Панель запущена не от root и без sudo без пароля — действия запуска/остановки могут быть отклонены.",
"The source folder is a Git repository. Pull updates, install requirements.txt if it changed, and reload.":"Папка исходников — Git-репозиторий. Получить обновления, установить requirements.txt при изменении и перезапустить.",
"Time":"Время",
"To":"Куда",
"Token name, e.g. chatgpt":"Имя токена, например chatgpt",
"Turn on \"● Record\" in a console to save every command and its output.":"Включите «● Запись» в консоли, чтобы сохранять каждую команду и её вывод.",
"Two-factor authentication (2FA)":"Двухфакторная аутентификация (2FA)",
"UFW firewall is not installed on this server.":"Файрвол UFW не установлен на этом сервере.",
"Up":"Вверх",
"Use an authenticator app (Google Authenticator, Aegis, Authy…). Login will ask for a 6-digit code.":"Используйте приложение-аутентификатор (Google Authenticator, Aegis, Authy…). При входе будет запрашиваться 6-значный код.",
"Webhook URL (GitHub / GitLab push event, method POST)":"URL вебхука (событие push GitHub / GitLab, метод POST)",
"Webhook disabled":"Вебхук отключён",
"Webhook enabled ✔":"Вебхук включён ✔",
"Who":"Кто",
"Your new token":"Ваш новый токен",
"active":"активна",
"inactive":"неактивна",
"enabled":"включена",
"disable":"отключить",
"stop":"остановить",
"not installed":"не установлено",
"just now":"только что",
"m ago":"мин назад",
"h ago":"ч назад",
"crontab is not available on this server.":"crontab недоступен на этом сервере.",
"systemd is not available on this server.":"systemd недоступен на этом сервере.",
"{0} recovery codes left":"Осталось кодов восстановления: {0}",
"■ Stop recording":"■ Остановить запись",
"● Record":"● Запись",
"▶ Run":"▶ Запустить",
"Filter files and folders…":"Фильтр файлов и папок…",
"Filter ports, addresses, processes…":"Фильтр портов, адресов, процессов…",
"Firewall (UFW)":"Файрвол (UFW)"
},
tg:{
"1. Scan the QR code with your authenticator app, or type this secret:":"1. QR-кодро бо барномаи аутентификатор скан кунед ё ин рамзи махфиро ворид намоед:",
"2. Enter the 6-digit code to confirm:":"2. Барои тасдиқ рамзи 6-рақамаро ворид кунед:",
"2FA enabled ✔":"2FA фаъол шуд ✔",
"6-digit code or recovery code":"Рамзи 6-рақама ё рамзи барқарорсозӣ",
"AI & activity":"AI ва фаъолият",
"Action":"Амал",
"Activity log":"Ҷурнали амалҳо",
"Add a cron job":"Иловаи вазифаи cron",
"Add a rule":"Иловаи қоида",
"Add a service to the list, e.g. myapp":"Хидматро ба рӯйхат илова кунед, масалан myapp",
"Add job":"Иловаи вазифа",
"Add key":"Иловаи калид",
"Add rule":"Иловаи қоида",
"Added inside this site block of the Caddyfile. Invalid directives are rejected.":"Ба дохили блоки ин сайт дар Caddyfile илова мешавад. Директиваҳои нодуруст рад карда мешаванд.",
"Allow":"Иҷозат додан",
"Anonymous":"Номаълум",
"Backup created ✔":"Нусхаи эҳтиётӣ сохта шуд ✔",
"Backups":"Нусхаҳои эҳтиётӣ",
"Cancel":"Бекор кардан",
"Clear the whole activity log?":"Тамоми ҷурнали амалҳо тоза карда шавад?",
"Command":"Фармон",
"Command, e.g. cd ~/bot && ./venv/bin/python job.py":"Фармон, масалан cd ~/bot && ./venv/bin/python job.py",
"Commands":"Фармонҳо",
"Confirm":"Тасдиқ кардан",
"Connect ChatGPT / AI agents":"Пайвастани ChatGPT / агентҳои AI",
"Console recordings":"Сабтҳои консол",
"Containers":"Контейнерҳо",
"Copy it now — it will not be shown again.":"Ҳозир нусха кунед — дубора нишон дода намешавад.",
"Copy prompt":"Нусхаи промпт",
"Copy prompt with token":"Нусхаи промпт бо токен",
"Copy token":"Нусхаи токен",
"Create an API token, give it to ChatGPT (or any agent) together with the prompt below. A \"read\" token can only view; a \"full\" token can also run commands. Every action is recorded in the activity log.":"API-токен созед ва онро якҷоя бо промпти поён ба ChatGPT (ё ҳар агенти дигар) диҳед. Токени «read» танҳо дида метавонад, «full» фармонҳоро ҳам иҷро мекунад. Ҳар амал дар ҷурнал сабт мешавад.",
"Create token":"Сохтани токен",
"Cron expression, e.g. 30 2 * * 1":"Ифодаи cron, масалан 30 2 * * 1",
"Cron jobs":"Вазифаҳои cron",
"Custom Caddy directives (advanced, optional)":"Директиваҳои Caddy-и худӣ (иловагӣ)",
"Custom expression…":"Ифодаи худӣ…",
"Delete backup {0}?":"Нусхаи {0} нест карда шавад?",
"Delete firewall rule #{0}?":"Қоидаи файрвол №{0} нест карда шавад?",
"Delete this cron job?":"Ин вазифаи cron нест карда шавад?",
"Delete this recording?":"Ин сабт нест карда шавад?",
"Deny":"Манъ кардан",
"Details":"Тафсилот",
"Disable 2FA":"Хомӯш кардани 2FA",
"Disable at boot":"Хомӯш кардани оғози худкор",
"Disable firewall":"Хомӯш кардани файрвол",
"Disable the firewall?":"Файрвол хомӯш карда шавад?",
"Disable webhook":"Хомӯш кардани вебхук",
"Disabled jobs are stored as lines starting with #DISABLED#.":"Вазифаҳои хомӯшшуда ҳамчун сатрҳое, ки бо #DISABLED# оғоз мешаванд, нигоҳ дошта мешаванд.",
"Docker":"Docker",
"Docker is not installed on this server.":"Docker дар ин сервер насб нашудааст.",
"Done":"Тайёр",
"Done ✔":"Тайёр ✔",
"Down":"Поён",
"Edit cron job":"Таҳрири вазифаи cron",
"Enable 2FA":"Фаъол кардани 2FA",
"Enable at boot":"Фаъол кардани оғози худкор",
"Enable firewall":"Фаъол кардани файрвол",
"Enable webhook":"Фаъол кардани вебхук",
"Enter a port":"Портро ворид кунед",
"Enter your 2FA code":"Рамзи 2FA-ро ворид кунед",
"Every {0} minutes":"Ҳар {0} дақиқа",
"Everyone":"Ҳама",
"Everything done through the panel or the API: who, what, when.":"Ҳар чизе, ки тавассути панел ё API анҷом ёфт: кӣ, чӣ, кай.",
"Force kill (SIGKILL) process {0} (PID {1})?":"Раванди {0} (PID {1}) маҷбурӣ қатъ карда шавад (SIGKILL)?",
"From":"Аз",
"From IP (optional)":"Аз IP (ихтиёрӣ)",
"Full access":"Дастрасии пурра",
"Git pull & reload":"Git pull ва аз нав оғоз",
"Git pull done ✔":"Git pull анҷом ёфт ✔",
"I saved them":"Ман захира кардам",
"KILL":"KILL",
"Keep this URL secret — anyone who knows it can trigger a deploy.":"Ин URL-ро махфӣ нигоҳ доред — ҳар касе, ки онро медонад, метавонад deploy оғоз кунад.",
"Key added ✔":"Калид илова шуд ✔",
"Kill":"Қатъ кардан",
"Last used":"Истифодаи охирин",
"Limit":"Маҳдудият",
"Logs":"Логҳо",
"Make sure SSH (port {0}) stays allowed before enabling the firewall.":"Пеш аз фаъол кардани файрвол боварӣ ҳосил кунед, ки SSH (порти {0}) иҷозат дорад.",
"No cron jobs yet.":"Ҳоло вазифаи cron нест.",
"OK":"OK",
"Output":"Натиҷа",
"Panel":"Панел",
"Paste a public key first":"Аввал калиди оммавиро гузоред",
"Port or range, e.g. 8080 or 8000:8100":"Порт ё диапазон, масалан 8080 ё 8000:8100",
"Prompt for ChatGPT":"Промпт барои ChatGPT",
"Public keys allowed to log in as this user":"Калидҳои оммавие, ки барои воридшавӣ ҳамчун ин корбар иҷозат доранд",
"Pull images":"Боргирии образҳо",
"Raw crontab editor":"Таҳриргари crontab (матнӣ)",
"Read only":"Танҳо хондан",
"Recording started":"Сабт оғоз шуд",
"Recording stopped":"Сабт қатъ шуд",
"Recovery codes":"Рамзҳои барқарорсозӣ",
"Remove this SSH key? Make sure you still have another way to log in.":"Ин калиди SSH тоза карда шавад? Боварӣ ҳосил кунед, ки роҳи дигари воридшавӣ доред.",
"Restart service {0}?":"Хидмати {0} аз нав оғоз карда шавад?",
"Revoke this token? Anything using it will stop working.":"Ин токен бекор карда шавад? Ҳар чизе, ки онро истифода мебарад, кор карданро бас мекунад.",
"Rules":"Қоидаҳо",
"SSH keys":"Калидҳои SSH",
"Save raw crontab":"Захираи crontab",
"Save these one-time codes somewhere safe. Each works once if you lose your phone.":"Ин рамзҳои яккарата дар ҷои бехатар захира кунед. Агар телефонро гум кунед, ҳар яке як бор кор мекунад.",
"Schedule":"Ҷадвал",
"Schedule and command are required":"Ҷадвал ва фармон лозиманд",
"Search activity…":"Ҷустуҷӯ дар ҷурнал…",
"Services":"Хидматҳо",
"Signal sent ✔":"Сигнал фиристода шуд ✔",
"Stop (SIGTERM) process {0} (PID {1})?":"Раванди {0} (PID {1}) қатъ карда шавад (SIGTERM)?",
"Stop and remove containers of project {0}?":"Контейнерҳои лоиҳаи {0} қатъ ва нест карда шаванд?",
"Stop container {0}?":"Контейнери {0} қатъ карда шавад?",
"Stop service {0}?":"Хидмати {0} қатъ карда шавад?",
"System":"Система",
"The panel is not running as root and has no passwordless sudo — start/stop actions may be refused.":"Панел на аз root ва бе sudo-и бепарол кор мекунад — амалҳои оғоз/қатъ метавонанд рад шаванд.",
"The source folder is a Git repository. Pull updates, install requirements.txt if it changed, and reload.":"Папкаи сарчашма репозиторияи Git аст. Навсозиро мегирад, requirements.txt-ро дар сурати тағйир насб мекунад ва аз нав оғоз мекунад.",
"Time":"Вақт",
"To":"Ба",
"Token name, e.g. chatgpt":"Номи токен, масалан chatgpt",
"Turn on \"● Record\" in a console to save every command and its output.":"Дар консол «● Сабт»-ро фаъол кунед, то ҳар фармон ва натиҷаи он захира шавад.",
"Two-factor authentication (2FA)":"Аутентификатсияи дуомил (2FA)",
"UFW firewall is not installed on this server.":"Файрволи UFW дар ин сервер насб нашудааст.",
"Up":"Боло",
"Use an authenticator app (Google Authenticator, Aegis, Authy…). Login will ask for a 6-digit code.":"Барномаи аутентификатор (Google Authenticator, Aegis, Authy…) истифода баред. Ҳангоми воридшавӣ рамзи 6-рақама талаб мешавад.",
"Webhook URL (GitHub / GitLab push event, method POST)":"URL-и вебхук (рӯйдоди push-и GitHub / GitLab, усули POST)",
"Webhook disabled":"Вебхук хомӯш шуд",
"Webhook enabled ✔":"Вебхук фаъол шуд ✔",
"Who":"Кӣ",
"Your new token":"Токени нави шумо",
"active":"фаъол",
"inactive":"ғайрифаъол",
"enabled":"фаъол шудааст",
"disable":"хомӯш кардан",
"stop":"қатъ кардан",
"not installed":"насб нашудааст",
"just now":"ҳозир",
"m ago":"дақ. пеш",
"h ago":"соат пеш",
"crontab is not available on this server.":"crontab дар ин сервер дастрас нест.",
"systemd is not available on this server.":"systemd дар ин сервер дастрас нест.",
"{0} recovery codes left":"Рамзҳои барқарорсозии монда: {0}",
"■ Stop recording":"■ Қатъи сабт",
"● Record":"● Сабт",
"▶ Run":"▶ Иҷро",
"Filter files and folders…":"Филтри файлҳо ва папкаҳо…",
"Filter ports, addresses, processes…":"Филтри портҳо, суроғаҳо, равандҳо…",
"Firewall (UFW)":"Файрвол (UFW)"
}};
const YE={
"2fa_on":["2FA is already enabled","2FA уже включена","2FA аллакай фаъол аст"],
"ai_readonly":["This token is read-only","Этот токен только для чтения","Ин токен танҳо барои хондан аст"],
"backup_big":["The backup would be too large","Резервная копия получится слишком большой","Нусхаи эҳтиётӣ аз ҳад калон мешавад"],
"backup_disk":["Not enough free disk space for the backup","Недостаточно места на диске для копии","Барои нусха ҷои холии диск кофӣ нест"],
"backup_fail":["Backup failed","Не удалось создать резервную копию","Нусхаи эҳтиётӣ сохта нашуд"],
"bad_2fa":["Wrong 2FA code","Неверный код 2FA","Рамзи 2FA нодуруст аст"],
"bad_sig":["Invalid signature","Неверная подпись","Имзо нодуруст аст"],
"cron_bad":["Invalid cron line","Неверная строка cron","Сатри cron нодуруст аст"],
"cron_cmd":["Invalid cron command","Неверная команда cron","Фармони cron нодуруст аст"],
"cron_fail":["Could not save the crontab","Не удалось сохранить crontab","crontab захира нашуд"],
"cron_schedule":["Invalid cron schedule","Неверное расписание cron","Ҷадвали cron нодуруст аст"],
"docker_fail":["The Docker command failed","Команда Docker завершилась ошибкой","Фармони Docker хато дод"],
"exec_off":["Running commands through the API is disabled","Выполнение команд через API отключено","Иҷрои фармонҳо тавассути API хомӯш аст"],
"extra_bad":["Invalid Caddy directives","Неверные директивы Caddy","Директиваҳои Caddy нодурустанд"],
"extra_brace":["Unbalanced braces in the Caddy directives","Несбалансированные скобки в директивах Caddy","Қавсҳо дар директиваҳои Caddy мувозинат надоранд"],
"extra_long":["The Caddy directives are too long","Директивы Caddy слишком длинные","Директиваҳои Caddy аз ҳад дароз"],
"git_fail":["The Git command failed","Команда Git завершилась ошибкой","Фармони Git хато дод"],
"hook_bad":["Invalid webhook token","Неверный токен вебхука","Токени вебхук нодуруст аст"],
"kill_self":["The panel will not stop its own process","Панель не остановит собственный процесс","Панел раванди худро қатъ намекунад"],
"need_2fa":["A 2FA code is required","Требуется код 2FA","Рамзи 2FA лозим аст"],
"need_root":["Root privileges are required","Нужны права root","Ҳуқуқи root лозим аст"],
"no_backup":["Backup not found","Резервная копия не найдена","Нусхаи эҳтиётӣ ёфт нашуд"],
"no_cron":["crontab is not available on this server","crontab недоступен на этом сервере","crontab дар ин сервер дастрас нест"],
"no_docker":["Docker is not installed on this server","Docker не установлен на этом сервере","Docker дар ин сервер насб нашудааст"],
"no_git":["This folder is not a Git repository","Эта папка не является Git-репозиторием","Ин папка репозиторияи Git нест"],
"no_key":["SSH key not found","SSH-ключ не найден","Калиди SSH ёфт нашуд"],
"no_proc":["Process not found","Процесс не найден","Раванд ёфт нашуд"],
"no_project":["Project folder not found","Папка проекта не найдена","Папкаи лоиҳа ёфт нашуд"],
"no_rec":["Recording not found","Запись не найдена","Сабт ёфт нашуд"],
"no_systemd":["systemd is not available on this server","systemd недоступен на этом сервере","systemd дар ин сервер дастрас нест"],
"no_tool":["A required tool is not installed","Нужный инструмент не установлен","Абзори лозимӣ насб нашудааст"],
"no_ufw":["UFW is not installed on this server","UFW не установлен на этом сервере","UFW дар ин сервер насб нашудааст"],
"perm":["Permission denied","Недостаточно прав","Ҳуқуқ кофӣ нест"],
"rate":["Too many requests — try again later","Слишком много запросов — повторите позже","Дархостҳо аз ҳад зиёд — баъдтар кӯшиш кунед"],
"session_only":["Only available in a browser session, not with API tokens","Доступно только в сессии браузера, не по API-токену","Танҳо дар сессияи браузер дастрас аст, на бо токени API"],
"ssh_dup":["This SSH key already exists","Этот SSH-ключ уже есть","Ин калиди SSH аллакай мавҷуд аст"],
"ssh_key":["Invalid SSH public key","Неверный публичный SSH-ключ","Калиди оммавии SSH нодуруст аст"],
"svc_bad":["Invalid service name","Неверное имя службы","Номи хидмат нодуруст аст"],
"svc_fail":["The service action failed","Действие со службой не удалось","Амал бо хидмат ноком шуд"],
"tok_name":["Invalid token name (letters, digits, _ . - and space, up to 32)","Неверное имя токена (буквы, цифры, _ . - и пробел, до 32)","Номи токен нодуруст (ҳарф, рақам, _ . - ва фосила, то 32)"],
"too_many_tokens":["Too many tokens (maximum 10)","Слишком много токенов (максимум 10)","Токенҳо аз ҳад зиёданд (ҳадди аксар 10)"],
"ufw_bad":["Invalid firewall rule","Неверное правило файрвола","Қоидаи файрвол нодуруст аст"],
"ufw_fail":["The UFW command failed","Команда UFW завершилась ошибкой","Фармони UFW хато дод"],
"ufw_ip":["Invalid IP address","Неверный IP-адрес","Суроғаи IP нодуруст аст"],
"ufw_port":["Invalid port","Неверный порт","Порт нодуруст аст"],
"ufw_ssh":["Refusing to block the SSH port","Блокировка порта SSH отклонена","Манъи порти SSH рад карда шуд"]
};
Object.keys(Y).forEach(l=>Object.assign(I[l],Y[l]));
Object.keys(YE).forEach(c=>{['en','ru','tg'].forEach((l,i)=>{I[l]['e.'+c]=YE[c][i]})});
const Z={
ru:{
"Connect Google Drive":"Подключить Google Drive",
"Create an OAuth client of type \"TVs and Limited Input devices\" in Google Cloud Console, enable the Google Drive API, then paste the keys here.":"Создайте в Google Cloud Console OAuth-клиент типа «TV и устройства с ограниченным вводом», включите Google Drive API и вставьте ключи сюда.",
"1. Open this page on any device:":"1. Откройте эту страницу на любом устройстве:",
"2. Enter this code:":"2. Введите этот код:",
"Waiting for confirmation…":"Ожидание подтверждения…",
"Google Drive connected ✔":"Google Drive подключён ✔",
"Access was denied":"Доступ отклонён",
"The code expired — try again":"Срок кода истёк — попробуйте снова",
"Error":"Ошибка",
"Connected":"Подключено",
"Disconnect":"Отключить",
"Disconnect Google Drive? Files already on Drive stay there.":"Отключить Google Drive? Файлы, уже загруженные на Drive, останутся там.",
"Back up now":"Сделать копию сейчас",
"Backing up…":"Копирование…",
"Backup started":"Копирование запущено",
"Last backup":"Последняя копия",
"Next automatic backup":"Следующая автоматическая копия",
"Automatic backup is off":"Автоматическая копия выключена",
"files on Drive":"файлов на Drive",
"What to back up":"Что копировать",
"Add folder or file":"Добавить папку или файл",
"Nothing selected yet — add the folders and files you want on Drive.":"Пока ничего не выбрано — добавьте папки и файлы, которые нужны на Drive.",
"Choose what to back up":"Выберите, что копировать",
"This folder":"Эта папка",
"Added ✔":"Добавлено ✔",
"Remove from backup":"Убрать из копирования",
"Home folder":"Домашняя папка",
"Only changed files are uploaded; each file keeps its last {0} versions. The panel secrets and ~/.ssh are never uploaded.":"Загружаются только изменённые файлы; у каждого файла хранятся последние {0} версии. Секреты панели и ~/.ssh никогда не загружаются.",
"Schedule and rules":"Расписание и правила",
"Automatic backup every day":"Автоматическая копия каждый день",
"Versions to keep per file":"Сколько версий хранить для файла",
"Skip files larger than (MB)":"Пропускать файлы больше (МБ)",
"Folder name on Drive":"Имя папки на Drive",
"Move files deleted on the server to Drive trash":"Переносить удалённые на сервере файлы в корзину Drive",
"Exclude (one pattern per line)":"Исключить (один шаблон на строку)",
"History":"История",
"Type":"Тип",
"Uploaded":"Загружено",
"Unchanged":"Без изменений",
"Errors":"Ошибки",
"Size":"Размер",
"Duration":"Длительность",
"Automatic":"Автоматически",
"Manual":"Вручную",
"Log":"Журнал"
},
tg:{
"Connect Google Drive":"Пайвастани Google Drive",
"Create an OAuth client of type \"TVs and Limited Input devices\" in Google Cloud Console, enable the Google Drive API, then paste the keys here.":"Дар Google Cloud Console OAuth-клиенти навъи «TVs and Limited Input devices» созед, Google Drive API-ро фаъол кунед ва калидҳоро дар ин ҷо гузоред.",
"1. Open this page on any device:":"1. Ин саҳифаро дар ҳар дастгоҳ кушоед:",
"2. Enter this code:":"2. Ин рамзро ворид кунед:",
"Waiting for confirmation…":"Интизори тасдиқ…",
"Google Drive connected ✔":"Google Drive пайваст шуд ✔",
"Access was denied":"Дастрасӣ рад карда шуд",
"The code expired — try again":"Муҳлати рамз гузашт — дубора кӯшиш кунед",
"Error":"Хато",
"Connected":"Пайваст аст",
"Disconnect":"Ҷудо кардан",
"Disconnect Google Drive? Files already on Drive stay there.":"Google Drive ҷудо карда шавад? Файлҳое, ки аллакай дар Drive ҳастанд, мемонанд.",
"Back up now":"Ҳозир нусха гирифтан",
"Backing up…":"Нусха гирифта мешавад…",
"Backup started":"Нусхагирӣ оғоз шуд",
"Last backup":"Нусхаи охирин",
"Next automatic backup":"Нусхаи худкори навбатӣ",
"Automatic backup is off":"Нусхаи худкор хомӯш аст",
"files on Drive":"файл дар Drive",
"What to back up":"Чӣ нусха гирифта шавад",
"Add folder or file":"Иловаи папка ё файл",
"Nothing selected yet — add the folders and files you want on Drive.":"Ҳоло чизе интихоб нашудааст — папкаҳо ва файлҳоеро, ки дар Drive лозиманд, илова кунед.",
"Choose what to back up":"Интихоб кунед, ки чӣ нусха гирифта шавад",
"This folder":"Ин папка",
"Added ✔":"Илова шуд ✔",
"Remove from backup":"Аз нусхагирӣ тоза кардан",
"Home folder":"Папкаи асосӣ",
"Only changed files are uploaded; each file keeps its last {0} versions. The panel secrets and ~/.ssh are never uploaded.":"Танҳо файлҳои тағйирёфта бор мешаванд; барои ҳар файл {0} нусхаи охирин нигоҳ дошта мешавад. Сирри панел ва ~/.ssh ҳеҷ гоҳ бор намешаванд.",
"Schedule and rules":"Ҷадвал ва қоидаҳо",
"Automatic backup every day":"Нусхаи худкор ҳар рӯз",
"Versions to keep per file":"Чанд нусха барои ҳар файл нигоҳ дошта шавад",
"Skip files larger than (MB)":"Файлҳои калонтар аз (МБ) гузаронида шаванд",
"Folder name on Drive":"Номи папка дар Drive",
"Move files deleted on the server to Drive trash":"Файлҳои дар сервер нестшуда ба сабади Drive бурда шаванд",
"Exclude (one pattern per line)":"Истисно (як шаблон дар як сатр)",
"History":"Таърих",
"Type":"Навъ",
"Uploaded":"Бор шуд",
"Unchanged":"Бетағйир",
"Errors":"Хатоҳо",
"Size":"Андоза",
"Duration":"Давомнокӣ",
"Automatic":"Худкор",
"Manual":"Дастӣ",
"Log":"Ҷурнал"
}};
Object.keys(Z).forEach(l=>Object.assign(I[l],Z[l]));
const ZE={
"drive_cfg":["Enter the Client ID and Client secret first","Сначала введите Client ID и Client secret","Аввал Client ID ва Client secret-ро ворид кунед"],
"drive_conn":["Google Drive is not connected","Google Drive не подключён","Google Drive пайваст нест"],
"drive_auth":["Google rejected the login — check the keys or reconnect","Google отклонил вход — проверьте ключи или подключитесь заново","Google воридшавиро рад кард — калидҳоро санҷед ё дубора пайваст шавед"],
"drive_api":["Google Drive request failed — try again later","Запрос к Google Drive не удался — повторите позже","Дархост ба Google Drive ноком шуд — баъдтар кӯшиш кунед"],
"drive_run":["A backup is already running","Копирование уже выполняется","Нусхагирӣ аллакай идома дорад"],
"drive_bad":["Invalid value","Неверное значение","Қиммат нодуруст аст"],
"drive_src":["The selected path was not found","Выбранный путь не найден","Масири интихобшуда ёфт нашуд"],
"drive_secret":["The panel secrets and ~/.ssh cannot be backed up to Drive","Секреты панели и ~/.ssh нельзя копировать на Drive","Сирри панел ва ~/.ssh-ро ба Drive нусха кардан мумкин нест"],
"drive_nosrc":["Add at least one folder or file to back up","Добавьте хотя бы одну папку или файл","Ақаллан як папка ё файл илова кунед"],
"drive_cancel":["Cancelled","Отменено","Бекор карда шуд"]};
I.ru['Show all']='Показать все';I.tg['Show all']='Ҳамаро нишон додан';I.ru['＋ Save command']='＋ Сохранить команду';I.tg['＋ Save command']='＋ Захираи фармон';
Object.keys(ZE).forEach(c=>{['en','ru','tg'].forEach((l,i)=>{I[l]['e.'+c]=ZE[c][i]})});

let LANG='en';
try{LANG=localStorage.getItem('lang')||''}catch(e){}
if(!['en','ru','tg'].includes(LANG)){const nl=(navigator.language||'en').slice(0,2).toLowerCase();LANG=nl=='ru'?'ru':nl=='tg'?'tg':'en'}
function t(k,...a){let s=(I[LANG]&&I[LANG][k])||I.en[k]||k;a.forEach((v,i)=>{s=s.split('{'+i+'}').join(v)});return s}
function terr(d){
  if(typeof d!=='string')return t('Invalid input');
  if(d.startsWith('e:')){const p=d.slice(2).split('|'),m=t('e.'+p[0]);return (m=='e.'+p[0]?d:m)+(p.length>1?' — '+p.slice(1).join('|'):'')}
  return d;
}
function tx(root){
  const w=document.createTreeWalker(root,NodeFilter.SHOW_TEXT,{acceptNode:n=>{const p=n.parentElement;return(!p||p.closest('script,style,svg,textarea,pre,[data-dyn]'))?NodeFilter.FILTER_REJECT:NodeFilter.FILTER_ACCEPT}});
  const ns=[];while(w.nextNode())ns.push(w.currentNode);
  ns.forEach(n=>{
    if(n.__en===undefined)n.__en=n.nodeValue;
    const m=n.__en.match(/^(\s*)([\s\S]*?)(\s*)$/);
    n.nodeValue=m[1]+(m[2]?t(m[2]):'')+m[3];
  });
  root.querySelectorAll('[placeholder]').forEach(e=>{if(e.__ph===undefined)e.__ph=e.getAttribute('placeholder');e.setAttribute('placeholder',t(e.__ph))});
}
function renderLang(){
  $$('[data-lang-bar]').forEach(b=>{b.innerHTML=['en','ru','tg'].map(l=>`<button type="button" data-l="${l}" class="${l==LANG?'on':''}">${l.toUpperCase()}</button>`).join('')});
  $$('[data-theme-btn]').forEach(b=>{b.title=t('Switch theme');b.setAttribute('aria-label',t('Switch theme'))});
}
function setLang(l){
  LANG=l;try{localStorage.setItem('lang',l)}catch(e){}
  document.documentElement.lang=l;renderLang();tx(document.body);
  if(!$('#app').classList.contains('hide')){$('#ulSt').textContent=t('200MiB maximum size');route()}
}
document.addEventListener('click',e=>{const a=e.target.closest('[data-l]');if(a)setLang(a.dataset.l)});

/* ═════════ helpers ═════════ */
const $=s=>document.querySelector(s),$$=s=>document.querySelectorAll(s);
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmt=n=>n<1024?n+' '+t('bytes'):n<1048576?(n/1024).toFixed(1)+' '+t('KB'):n<1073741824?(n/1048576).toFixed(1)+' '+t('MB'):(n/1073741824).toFixed(1)+' '+t('GB');
const fdate=ts=>{const d=new Date(ts*1000),p=x=>String(x).padStart(2,'0');return d.getFullYear()+'-'+p(d.getMonth()+1)+'-'+p(d.getDate())+' '+p(d.getHours())+':'+p(d.getMinutes())};
const ic=(n,a='',c='ic',ti='')=>`<svg class="${c}" ${a}>${ti?`<title>${esc(ti)}</title>`:''}<use href="#i-${n}"/></svg>`;
const join=(a,b)=>a?a+'/'+b:b;
const dirname=p=>p.split('/').slice(0,-1).join('/');
async function api(url,opt={}){
  const b=(typeof _lb!=='undefined'&&_lb&&_lb.isConnected&&Date.now()-_lt<900)?_lb:null;if(b)busy(b,true);
  try{
    const r=await fetch(url,opt);
    if(r.status==401){showLogin();throw 0}
    if(!r.ok){const e=await r.json().catch(()=>({detail:r.statusText}));alert(terr(e.detail));throw 0}
    return r;
  }finally{if(b)busy(b,false)}
}
const post=(u,b)=>api(u,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b||{})});
const getj=async u=>(await api(u)).json();
let ROOTP='',ME={},pendingCwd=null,pendingCmd=null;
function go(page,path){location.hash='#/'+page+(path?'/'+path.split('/').map(encodeURIComponent).join('/'):'')}

/* ═════════ login ═════════ */
function showLogin(){$('#app').classList.add('hide');$('#login').classList.remove('hide');$('#pw').focus()}
async function showApp(){
  $('#login').classList.add('hide');$('#app').classList.remove('hide');
  ME=await getj('/api/me');ROOTP=ME.root;$('#ulSt').textContent=t('200MiB maximum size');route();
}
$('#loginBtn').onclick=async()=>{
  $('#lerr').textContent='';const btn=$('#loginBtn');busy(btn,true);
  try{
    const r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:$('#pw').value,code:$('#code').value.trim()})});
    if(r.ok){$('#pw').value='';$('#code').value='';$('#code').classList.add('hide');showApp()}
    else{
      const d=(await r.json().catch(()=>({}))).detail;
      if(d=='e:need_2fa'){$('#code').classList.remove('hide');$('#code').focus();$('#lerr').textContent=t('Enter your 2FA code')}
      else $('#lerr').textContent=terr(d);
    }
  }finally{busy(btn,false)}
};
['#pw','#code'].forEach(s=>$(s).addEventListener('keydown',e=>{if(e.key=='Enter')$('#loginBtn').click()}));
$('#logout').onclick=async()=>{await fetch('/api/logout',{method:'POST'});location.reload()};
$('#burger').onclick=()=>document.body.classList.toggle('navopen');
$('#scrim').onclick=()=>document.body.classList.remove('navopen');

/* ═════════ theme ═════════ */
function setTheme(th){document.documentElement.dataset.theme=th;try{localStorage.setItem('theme',th)}catch(e){}}
document.addEventListener('click',e=>{if(e.target.closest('[data-theme-btn]'))setTheme(document.documentElement.dataset.theme=='dark'?'light':'dark')});

/* ═════════ router ═════════ */
const PAGES=['dash','consoles','files','edit','web','tasks','system','drive','remote','net','account','help'];
function route(){
  if($('#app').classList.contains('hide'))return;
  const parts=location.hash.replace(/^#\/?/,'').split('/');
  const page=parts[0]||'dash',rest=parts.slice(1).map(decodeURIComponent).join('/');
  const pg=PAGES.includes(page)?page:'dash';
  $$('.pg').forEach(p=>p.classList.add('hide'));
  $('#p-'+pg).classList.remove('hide');
  const TT={dash:'Dashboard',consoles:'Consoles',files:'Files',edit:'Files',web:'Web',tasks:'Tasks',system:'System',drive:'Google Drive',remote:'DefeQov Remote AI',net:'Network',account:'Account',help:'Help'};
  $$('a[data-r]').forEach(a=>a.classList.toggle('cur',a.dataset.r==(pg=='edit'?'files':pg)));
  document.body.classList.remove('navopen');if(full&&pg!='consoles')setFull(false);$('#pageTitle').textContent=t(TT[pg]);scrollTo(0,0);
  const fn=({dash:loadDash,consoles:showConsoles,files:()=>loadDir(rest),edit:()=>openFile(rest),web:()=>loadWeb(rest),tasks:()=>loadTasks(rest),system:()=>loadSystem(rest),drive:loadDrive,remote:()=>loadRemote(rest),net:loadNet,account:()=>loadAccount(rest),help:renderHelp})[pg];
  Promise.resolve().then(fn).catch(()=>{});
}
window.addEventListener('hashchange',route);

/* ═════════ v5 core: toasts, modals, busy buttons ═════════ */
function toast(m,k){
  let box=$('#toasts');if(!box){box=document.createElement('div');box.id='toasts';document.body.appendChild(box)}
  const e=document.createElement('div');e.className='toast '+(k||'info');e.textContent=m;
  e.onclick=()=>e.remove();box.appendChild(e);
  while(box.children.length>4)box.firstChild.remove();
  setTimeout(()=>{e.classList.add('out');setTimeout(()=>e.remove(),300)},k=='bad'?5200:2600);
}
window.alert=m=>{const s=String(m);toast(s,/✔/.test(s)?'ok':'bad')};
const okT=m=>toast(m||t('Done ✔'),'ok');
let _lb=null,_lt=0;
document.addEventListener('click',e=>{const b=e.target.closest('button,a.btn,svg.ic');if(b&&!b.disabled&&!b.closest('.mdl')){_lb=b;_lt=Date.now()}},true);
function busy(b,on){
  if(on){b._n=(b._n||0)+1;b.classList.add('busy');if(b.tagName=='BUTTON')b.disabled=true}
  else{b._n=Math.max(0,(b._n||1)-1);setTimeout(()=>{if(!b._n){b.classList.remove('busy');if(b.tagName=='BUTTON')b.disabled=false}},160)}
}
/* modal: fields=[{k,label,value,ph,area,type}] → object | null ; confirm → true/false */
function modal(o){return new Promise(res=>{
  const w=document.createElement('div');w.className='mdl';
  const fs=(o.fields||[]).map(f=>`<label class="ml">${esc(f.label||'')}</label>${f.area?`<textarea class="tin" data-k="${f.k}" rows="4" placeholder="${esc(f.ph||'')}">${esc(f.value||'')}</textarea>`:`<input class="tin" data-k="${f.k}" type="${f.type||'text'}" value="${esc(f.value||'')}" placeholder="${esc(f.ph||'')}" autocapitalize="off" autocorrect="off" spellcheck="false">`}`).join('');
  w.innerHTML=`<div class="mbox" role="dialog" aria-modal="true">${o.title?`<div class="mt">${esc(o.title)}</div>`:''}${o.msg?`<div class="mb">${esc(o.msg)}</div>`:''}${o.html||''}${fs}<div class="mf"><button class="btn" data-m="0">${esc(o.cancel||t('Cancel'))}</button><button class="btn ${o.danger?'bad':'pri'}" data-m="1">${esc(o.ok||t('OK'))}</button></div></div>`;
  const val=()=>{if(!o.fields)return true;const d={};w.querySelectorAll('[data-k]').forEach(i=>d[i.dataset.k]=i.value);return d};
  const done=v=>{document.removeEventListener('keydown',kd,true);w.remove();if(v)_lt=Date.now();res(v)};
  const kd=e=>{if(e.key=='Escape'){e.stopPropagation();done(o.fields?null:false)}else if(e.key=='Enter'&&e.target.tagName=='INPUT'){e.preventDefault();done(val())}};
  w.onclick=e=>{if(e.target===w)return done(o.fields?null:false);const b=e.target.closest('[data-m]');if(b)done(b.dataset.m=='1'?val():(o.fields?null:false))};
  document.addEventListener('keydown',kd,true);document.body.appendChild(w);
  (w.querySelector('input,textarea')||w.querySelector('[data-m="1"]')).focus();
})}
const askConfirm=(msg,o={})=>modal({msg,danger:o.danger!==false,ok:o.ok||t('OK'),title:o.title||''}).then(v=>!!v);
const askPrompt=async(msg,val='')=>{const r=await modal({title:msg,fields:[{k:'v',value:val}]});return r?r.v:null};
const askForm=(title,fields,ok)=>modal({title,fields,ok});
const setH=(el,h)=>{if(el&&el.__h!==h){el.__h=h;el.innerHTML=h}};
const setT=(el,v)=>{v=String(v);if(el&&el.textContent!==v)el.textContent=v};
const mk=h=>{const d=document.createElement('div');d.innerHTML=h.trim();return d.firstElementChild};
const NS_SVG='http://www.w3.org/2000/svg';
const ttab=(base,list,cur)=>`<div class="wtabs" style="margin:4px 0 14px">${list.map(([k,l])=>`<a class="wtab ${k==cur?'on':''}" href="#/${base}/${k}">${t(l)}</a>`).join('')}</div>`;
const note=(h,cls='')=>`<div class="warn ${cls}">${h}</div>`;
const tag=(txt,cls='')=>`<span class="tag ${cls}">${esc(txt)}</span>`;
const dbg=(cls)=>`<span class="dot ${cls||''}"></span>`;
const fsz=n=>fmt(n||0);
const ago=ts=>{if(!ts)return '—';const s=Math.floor(Date.now()/1000-ts);return s<60?t('just now'):s<3600?Math.floor(s/60)+t('m ago'):s<86400?Math.floor(s/3600)+t('h ago'):fdate(ts)};
const activeP=(p,tab)=>!$('#p-'+p).classList.contains('hide')&&(!tab||curTab[p]==tab);
const curTab={};

/* ═════════ dashboard (live server status) ═════════ */
const clamp=(v,a,b)=>Math.max(a,Math.min(b,v));
async function qj(u){const r=await fetch(u);if(r.status==401){showLogin();throw 0}if(!r.ok)throw 0;return r.json()}
const HMAX=60,SER={cpu:[],ram:[],rx:[],tx:[]};
let lastNet=null,rate={rx:0,tx:0},speedMax=10,lastStat=0,lastFull=0,tickBusy=false,inet=null,inetT=0,LAST=null,holdUntil=0;
const SCALES=[10,25,50,100,250,500,1000,2500,10000];
const pickScale=v=>SCALES.find(s=>s>=v)||SCALES[SCALES.length-1];
const push=(a,v)=>{a.push(v);if(a.length>HMAX)a.shift()};
const mbps=b=>b*8/1e6;
const fm=v=>v>=100?v.toFixed(0):v>=10?v.toFixed(1):v.toFixed(2);
const fup=s=>{const d=Math.floor(s/86400),h=Math.floor(s%86400/3600),m=Math.floor(s%3600/60);return d?d+t('uptime.d')+' '+h+t('uptime.h'):h+t('uptime.h')+' '+m+'′'};

/* ── speedometer (built once) ── */
function polar(cx,cy,r,deg){const a=deg*Math.PI/180;return[cx+r*Math.cos(a),cy+r*Math.sin(a)]}
function arcPath(cx,cy,r,a0,a1){const p=polar(cx,cy,r,a0),q=polar(cx,cy,r,a1);return`M${p[0].toFixed(2)} ${p[1].toFixed(2)}A${r} ${r} 0 ${a1-a0>180?1:0} 1 ${q[0].toFixed(2)} ${q[1].toFixed(2)}`}
function buildSpeedo(){
  const el=$('#spd');if(!el)return;
  const cx=120,cy=105;let h=`<path class="trk" d="${arcPath(cx,cy,88,135,405)}"/><path class="val" id="spdArc" pathLength="100" d="${arcPath(cx,cy,88,135,405)}"/>`;
  for(let i=0;i<=30;i++){const a=135+270*i/30,mj=i%6==0,p=polar(cx,cy,mj?96:99,a),q=polar(cx,cy,106,a);h+=`<line class="tk${mj?' mj':''}" x1="${p[0].toFixed(1)}" y1="${p[1].toFixed(1)}" x2="${q[0].toFixed(1)}" y2="${q[1].toFixed(1)}"/>`}
  for(let i=0;i<=5;i++){const p=polar(cx,cy,72,135+270*i/5);h+=`<text class="sl" id="sl${i}" x="${p[0].toFixed(1)}" y="${p[1].toFixed(1)}">0</text>`}
  h+=`<g id="needle"><path class="nd" d="M120 105L116 105L120 38L124 105Z"/></g><circle class="hub1" cx="120" cy="105" r="11"/><circle class="hub2" cx="120" cy="105" r="4.5"/>
  <text id="spdNum" x="120" y="160">0.0</text><text id="spdUnit" x="120" y="178">Mbps</text>`;
  el.innerHTML=h;setScale(10);
}
function setScale(s){speedMax=s;for(let i=0;i<=5;i++){const e=$('#sl'+i);if(e)e.textContent=Math.round(s*i/5)}}
function setSpeed(v){
  const p=clamp(v/speedMax,0,1),n=$('#needle');if(!n)return;
  n.style.transform='rotate('+(-135+270*p)+'deg)';
  $('#spdArc').style.strokeDasharray=(p*100).toFixed(1)+' 100';
  $('#spdNum').textContent=fm(v);
}

/* ── gauges ── */
function setGauge(id,pct,txt,sub,label){
  const p=$('#g'+id+'P');if(!p)return;pct=clamp(pct||0,0,100);
  p.style.strokeDasharray=pct.toFixed(1)+' 100';p.dataset.lv=pct>=90?'bad':pct>=75?'warn':'ok';
  $('#g'+id+'V').textContent=txt;$('#g'+id+'L').textContent=label;$('#g'+id+'S').textContent=sub||'\u00a0';
}

/* ── charts ── */
function area(vals,max,cls){
  if(vals.length<2)return'';
  const W=300,H=90,st=W/(HMAX-1),off=(HMAX-vals.length)*st;
  const pts=vals.map((v,i)=>(off+i*st).toFixed(1)+','+(H-clamp(v/max,0,1)*(H-6)-3).toFixed(1)).join(' ');
  return`<polygon class="ar ${cls}" points="${off.toFixed(1)},${H} ${pts} ${W},${H}"/><polyline class="ln ${cls}" points="${pts}"/>`;
}
const grid='<line class="gl" x1="0" y1="22" x2="300" y2="22"/><line class="gl" x1="0" y1="45" x2="300" y2="45"/><line class="gl" x1="0" y1="68" x2="300" y2="68"/>';
const leg=(c,l,v)=>`<span><i style="background:${c}"></i>${l}: <b>${v}</b></span>`;
const KPI=(ic,l,v,sub)=>`<div class="kpi"><div class="ki"><svg><use href="#i-${ic}"/></svg></div><div><small>${l}</small><b>${v}</b>${sub?`<em>${sub}</em>`:''}</div></div>`;

function sysState(s){
  if(inet&&!inet.online)return'bad';
  if(s&&(s.cpu>=90||s.ram>=92||s.disk>=95))return'warn';
  return'ok';
}
function renderState(s){
  const st=sysState(s),txt=t(st=='bad'?'Internet offline':st=='warn'?'Attention needed':'All systems operational');
  const p=$('#sysPill');p.dataset.s=st;$('#sysTxt').textContent=txt;
  $('#sideStat').dataset.s=st;$('#sideTxt').textContent=txt;
  const nb=$('#netBadge');if(nb){nb.dataset.s=inet&&!inet.online?'bad':'ok';nb.textContent=inet?t(inet.online?'Online':'Offline'):'…'}
}

async function tickStats(){
  if(tickBusy||document.hidden||$('#app').classList.contains('hide'))return;
  tickBusy=true;lastStat=Date.now();
  try{
    const s=await qj('/api/stats');LAST=s;
    if(Date.now()-inetT>8000){inetT=Date.now();qj('/api/internet').then(v=>{inet=v;renderState(LAST);renderInet()}).catch(()=>{})}
    const nt=s.net||{rx:0,tx:0},now=s.ts||Date.now()/1000;
    if(lastNet&&now>lastNet.ts){const dt=now-lastNet.ts;rate.rx=Math.max(0,(nt.rx-lastNet.rx)/dt);rate.tx=Math.max(0,(nt.tx-lastNet.tx)/dt)}
    lastNet={ts:now,rx:nt.rx,tx:nt.tx};
    push(SER.cpu,s.cpu);push(SER.ram,s.ram);push(SER.rx,mbps(rate.rx));push(SER.tx,mbps(rate.tx));
    renderState(s);
    if($('#p-dash').classList.contains('hide'))return;
    renderDash(s);
  }catch(e){}finally{tickBusy=false}
}
const DK={built:false};
function buildDash(s){
  DK.n=Math.min((s.percpu||[]).length,32);DK.hasTemp=s.temp!=null;
  const c=$('#cores');c.textContent='';DK.cores=[];
  for(let i=0;i<DK.n;i++){const e=document.createElement('i');c.appendChild(e);DK.cores.push(e)}
  const defs=[['clock','Uptime'],['bolt','Load average'],['proc','Processes'],['swap','Swap'],DK.hasTemp?['temp','Temperature']:['cpu','CPU frequency'],['wifi','Total traffic']];
  const k=$('#kpis');k.textContent='';
  DK.k=defs.map(([ic,l])=>{const e=mk(`<div class="kpi"><div class="ki"><svg><use href="#i-${ic}"/></svg></div><div><small></small><b>—</b><em></em></div></div>`);k.appendChild(e);return{key:l,l:e.querySelector('small'),v:e.querySelector('b'),e:e.querySelector('em')}});
  const sb=$('#sbar');sb.textContent='';
  DK.sb=[['clock','Uptime'],['bolt','Load average'],['wifi','Internet'],['disk','Disk usage'],['shield','Security']].map(([ic,l])=>{const e=mk(`<div><svg><use href="#i-${ic}"/></svg><div><small></small><b>—</b></div></div>`);sb.appendChild(e);return{key:l,l:e.querySelector('small'),v:e.querySelector('b')}});
  const chart=(el,n)=>{el.textContent='';[22,45,68].forEach(y=>{const l=document.createElementNS(NS_SVG,'line');l.setAttribute('class','gl');l.setAttribute('x1',0);l.setAttribute('x2',300);l.setAttribute('y1',y);l.setAttribute('y2',y);el.appendChild(l)});
    return n.map(cls=>{const pg=document.createElementNS(NS_SVG,'polygon'),pl=document.createElementNS(NS_SVG,'polyline');pg.setAttribute('class','ar '+cls);pl.setAttribute('class','ln '+cls);el.appendChild(pg);el.appendChild(pl);return{pg,pl}})};
  DK.cu=chart($('#chUse'),['b','a']);DK.cn=chart($('#chNet'),['b','a']);
  const leg=(el,items)=>{el.textContent='';return items.map(([c,l])=>{const sp=mk(`<span><i style="background:${c}"></i><u></u>: <b></b></span>`);el.appendChild(sp);return{l:sp.querySelector('u'),v:sp.querySelector('b'),key:l}})};
  DK.lu=leg($('#legUse'),[['var(--acc)','CPU'],['var(--acc2)','RAM']]);
  DK.ln=leg($('#legNet'),[['var(--acc)','Received'],['var(--acc2)','Sent']]);
  DK.built=true;
}
function plot(pair,vals,max){
  if(vals.length<2){pair.pg.removeAttribute('points');pair.pl.removeAttribute('points');return}
  const W=300,H=90,st=W/(HMAX-1),off=(HMAX-vals.length)*st;
  const pts=vals.map((v,i)=>(off+i*st).toFixed(1)+','+(H-clamp(v/max,0,1)*(H-6)-3).toFixed(1)).join(' ');
  pair.pl.setAttribute('points',pts);pair.pg.setAttribute('points',off.toFixed(1)+','+H+' '+pts+' '+W+','+H);
}
function renderDash(s){
  if(!DK.built||DK.n!=Math.min((s.percpu||[]).length,32)||DK.hasTemp!=(s.temp!=null))buildDash(s);
  setGauge('Cpu',s.cpu,Math.round(s.cpu)+'%',(s.freq?s.freq+' MHz · ':'')+s.cores+' '+t('Cores'),t('CPU'));
  setGauge('Ram',s.ram,Math.round(s.ram)+'%',fmt(s.ram_used)+' / '+fmt(s.ram_total),t('RAM'));
  setGauge('Disk',s.disk,Math.round(s.disk)+'%',fmt(s.disk_used)+' / '+fmt(s.disk_total),t('Disk'));
  setT($('#coreN'),s.cores);
  (s.percpu||[]).slice(0,DK.n).forEach((v,i)=>{const e=DK.cores[i];e.style.setProperty('--h',Math.max(3,v)+'%');const lv=v>=90?'bad':v>=75?'warn':'ok';if(e.dataset.lv!==lv)e.dataset.lv=lv});
  const rx=mbps(rate.rx),tx=mbps(rate.tx),cur=rx+tx;
  setT($('#rxV'),fm(rx));setT($('#txV'),fm(tx));renderInet();
  if(Date.now()>holdUntil){
    const n=Math.min(20,SER.rx.length);let peak=cur;
    for(let i=1;i<=n;i++)peak=Math.max(peak,SER.rx[SER.rx.length-i]+(SER.tx[SER.tx.length-i]||0));
    const want=pickScale(peak*1.15);if(want>speedMax||want<speedMax/4)setScale(want);
    setSpeed(cur);
  }
  const mxN=Math.max(1,...SER.rx,...SER.tx)*1.2;
  plot(DK.cu[0],SER.ram,100);plot(DK.cu[1],SER.cpu,100);plot(DK.cn[0],SER.tx,mxN);plot(DK.cn[1],SER.rx,mxN);
  setT(DK.lu[0].l,t('CPU'));setT(DK.lu[0].v,Math.round(s.cpu)+'%');setT(DK.lu[1].l,t('RAM'));setT(DK.lu[1].v,Math.round(s.ram)+'%');
  setT(DK.ln[0].l,t('Received'));setT(DK.ln[0].v,fm(rx)+' Mbps');setT(DK.ln[1].l,t('Sent'));setT(DK.ln[1].v,fm(tx)+' Mbps');
  const nt=s.net||{rx:0,tx:0},ld=s.load?s.load.map(x=>x.toFixed(2)).join(' / '):'';
  const kv=[[fup(s.uptime),''],[s.load?s.load[0].toFixed(2):'—',ld],[s.procs??'—',''],[s.swap!=null?Math.round(s.swap)+'%':'—',s.swap_total?fmt(s.swap_used)+' / '+fmt(s.swap_total):''],
    [DK.hasTemp?s.temp+'°C':(s.freq?s.freq+' MHz':'—'),''],[fmt(nt.rx+nt.tx),'↓ '+fmt(nt.rx)+' · ↑ '+fmt(nt.tx)]];
  DK.k.forEach((o,i)=>{setT(o.l,t(o.key));setT(o.v,kv[i][0]);setT(o.e,kv[i][1])});
  const sv=[fup(s.uptime),s.load?s.load[0].toFixed(2):'—',inet?(inet.online?inet.ping+' ms':t('Offline')):'…',Math.round(s.disk)+'%',t('Secure')];
  DK.sb.forEach((o,i)=>{setT(o.l,t(o.key));setT(o.v,sv[i])});
}
function renderInet(){
  const e=$('#pingV');if(e)setT(e,inet&&inet.online?inet.ping:'—');
  if(DK.sb)setT(DK.sb[2].v,inet?(inet.online?inet.ping+' ms':t('Offline')):'…');
}
async function loadDash(){
  lastFull=Date.now();
  const [cs,bs,ws,me]=await Promise.all([qj('/api/consoles'),qj('/api/bots'),qj('/api/webs'),qj('/api/me')]);
  ME=me;
  setT($('#hiName'),me.user||'admin');setT($('#hiSub'),[me.host,me.public_ip,me.os].filter(Boolean).join(' · '));
  const live=cs.filter(c=>c.alive);
  const empty=(msg,href)=>`<p style="color:var(--mut)">${msg} <a href="${href}">${t('Add one')}</a>.</p>`;
  setH($('#dashCons'),live.length?live.map(c=>`<div class="it"><span class="dot on"></span><a class="n" href="#/consoles">${esc(conName(c))}</a><span style="color:var(--mut)">/${esc(c.cwd)}</span></div>`).join(''):empty(t('No consoles yet.'),'#/consoles'));
  setH($('#dashTasks'),bs.length?bs.map(b=>`<div class="it"><span class="dot ${b.running?'on':''}"></span><a class="n" href="#/tasks">${esc(b.name)}</a><span style="color:var(--mut)">${t(b.running?'running':'stopped')}</span></div>`).join(''):empty(t('No tasks yet.'),'#/tasks'));
  setH($('#dashWeb'),ws.length?ws.map(w=>`<div class="it"><span class="dot ${w.running?'on':''}"></span><a class="n" href="#/web/${encodeURIComponent(w.name)}">${esc(w.domain)}</a><span style="color:var(--mut)">${w.building?t('building…'):w.enabled?t(w.running?'running':'not responding'):t('disabled')}</span></div>`).join(''):empty(t('No web apps yet.'),'#/web/new'));
  const run=bs.filter(b=>b.running).length,tot=bs.length;
  $('#dnV').setAttribute('stroke-dasharray',(tot?run/tot*100:0).toFixed(1)+' 100');
  setT($('#dnT'),tot?run+'/'+tot:'0');setT($('#dnS'),run+' '+t('running')+' · '+(tot-run)+' '+t('stopped'));
  const wr=ws.filter(w=>w.running).length;
  const Q=(ic,l,v,sub,h)=>`<a class="qk" href="${h}"><svg><use href="#i-${ic}"/></svg><b>${l}</b><span>${v}</span><small>${sub}</small><u>${t('Manage')}</u></a>`;
  setH($('#quick'),Q('term',t('Consoles'),live.length,t('running'),'#/consoles')
    +Q('bolt',t('Tasks'),run+'/'+tot,t('running'),'#/tasks')
    +Q('globe',t('Web'),wr+'/'+ws.length,t('running'),'#/web')
    +Q('folder',t('Files'),LAST?Math.round(LAST.disk)+'%':'—',t('Disk usage'),'#/files')
    +Q('wifi',t('Network'),'<small style="font-size:.95rem;word-break:break-all">'+esc(me.public_ip||'—')+'</small>',t('Server IP'),'#/net')
    +Q('proc',t('System'),'↗',t('Processes')+' · '+t('Services'),'#/system'));
  tickStats().catch(()=>{});
}

/* ═════════ System page: processes · services · docker · backups ═════════ */
const SYSTABS=[['procs','Processes'],['services','Services'],['docker','Docker'],['backups','Backups']];
let procSort='cpu',procQ='',procBusy=false,procT=null;
async function loadSystem(rest){
  const tab=SYSTABS.some(x=>x[0]==rest)?rest:'procs';curTab.system=tab;
  $('#sysTabs').innerHTML=ttab('system',SYSTABS,tab);
  await ({procs:sysProcs,services:sysServices,docker:sysDocker,backups:sysBackups})[tab]();
}
const unavail=(m)=>note(esc(m),'');

/* — processes — */
async function sysProcs(){
  const b=$('#sysBody');
  b.innerHTML=`<div class="row" style="margin-bottom:10px"><input class="tin" id="prq" placeholder="Search processes…" style="flex:1;min-width:150px" value="${esc(procQ)}" autocapitalize="off"><select class="tin" id="prs" style="width:auto"><option value="cpu">CPU</option><option value="mem">RAM</option></select><span class="hint" id="prn" data-dyn></span></div>
  <div class="tbw"><table class="tb" id="prt"><thead><tr><th>PID</th><th>User</th><th>Name</th><th>CPU %</th><th>RAM</th><th>Command</th><th></th></tr></thead><tbody></tbody></table></div>
  <p class="hint">Updates every 3 seconds while this tab is open.</p>`;
  tx(b);$('#prs').value=procSort;
  $('#prq').oninput=e=>{procQ=e.target.value.trim();clearTimeout(procT);procT=setTimeout(loadProcs,250)};
  $('#prs').onchange=e=>{procSort=e.target.value;loadProcs()};
  $('#prt tbody').onclick=async e=>{
    const bt=e.target.closest('[data-sig]');if(!bt)return;const tr=bt.closest('tr'),pid=tr.dataset.pid,nm=tr.dataset.name,sig=bt.dataset.sig;
    if(!await askConfirm(t(sig=='KILL'?'Force kill (SIGKILL) process {0} (PID {1})?':'Stop (SIGTERM) process {0} (PID {1})?',nm,pid),{ok:t(sig=='KILL'?'Kill':'Stop')}))return;
    try{await post('/api/procs/'+pid+'/kill',{sig});okT(t('Signal sent ✔'));setTimeout(loadProcs,600)}catch(err){}
  };
  await loadProcs();
}
function procRow(r){
  const tr=document.createElement('tr');tr.dataset.pid=r.pid;tr.dataset.name=r.name;
  tr.innerHTML='<td></td><td></td><td></td><td></td><td></td><td class="cmd"></td><td class="pa"><button class="btn" data-sig="TERM" title="SIGTERM">⏹</button><button class="btn bad" data-sig="KILL" title="SIGKILL">✕</button></td>';
  return tr;
}
function procFill(tr,r){
  const c=tr.children;setT(c[0],r.pid);setT(c[1],r.user);setT(c[2],r.name);setT(c[3],r.cpu.toFixed(1));setT(c[4],fmt(r.rss)+' · '+r.mem+'%');
  if(c[5].textContent!==r.cmd){c[5].textContent=r.cmd;c[5].title=r.cmd}
  tr.classList.toggle('hot',r.cpu>=50);
}
async function loadProcs(){
  if(procBusy||!activeP('system','procs')||!$('#prt'))return;procBusy=true;
  try{
    const r=await qj('/api/procs?sort='+procSort+'&q='+encodeURIComponent(procQ)+'&limit=250');
    const tb=$('#prt tbody'),old=new Map([...tb.children].map(x=>[x.dataset.pid,x]));let prev=null;
    r.items.forEach(it=>{
      let tr=old.get(String(it.pid));if(tr)old.delete(String(it.pid));else tr=procRow(it);
      procFill(tr,it);
      const want=prev?prev.nextSibling:tb.firstChild;if(tr!==want)tb.insertBefore(tr,want);
      prev=tr;
    });
    old.forEach(x=>x.remove());
    setT($('#prn'),r.items.length+' '+t('shown'));
  }catch(e){}finally{procBusy=false}
}
setInterval(()=>{if(!document.hidden&&activeP('system','procs'))loadProcs()},3000);

/* — services — */
let svcLogName=null;
async function sysServices(){
  const b=$('#sysBody'),r=await getj('/api/services');
  if(!r.available){b.innerHTML=unavail(t('systemd is not available on this server.')+(r.error?' '+r.error:''));return}
  let h='';
  if(!r.root&&!r.sudo)h+=note(esc(t('The panel is not running as root and has no passwordless sudo — start/stop actions may be refused.')),'');
  h+='<div class="list">'+r.items.map(s=>{
    const on=s.active=='active',bad=s.active=='failed';
    return `<div class="card" data-n="${esc(s.name)}"><div class="row">${dbg(on?'on':'')}<b>${esc(s.name)}</b><span style="color:var(--${on?'ok':bad?'bad':'mut'})">${esc(s.active)}${s.sub&&s.sub!=s.active?' · '+esc(s.sub):''}</span>${s.enabled?tag(s.enabled,s.enabled=='enabled'?'on':''):''}${s.load!='loaded'?tag(t('not installed')):''}</div>
    <small>${esc(s.desc||s.unit)}</small>
    <div class="acts"><button class="btn grn" data-a="start">${t('Start')}</button><button class="btn yel2" data-a="stop">${t('Stop')}</button><button class="btn" data-a="restart">${t('Restart')}</button><button class="btn" data-a="log">${t('Logs')}</button><button class="btn" data-a="${s.enabled=='enabled'?'disable':'enable'}">${t(s.enabled=='enabled'?'Disable at boot':'Enable at boot')}</button>${s.custom?`<button class="btn bad" data-a="rm">${t('Remove')}</button>`:''}</div></div>`}).join('')+'</div>';
  h+=`<div class="ig" style="max-width:480px;margin-top:12px"><input id="svcNew" placeholder="${esc(t('Add a service to the list, e.g. myapp'))}" autocapitalize="off"><button id="svcAdd">${t('Add')}</button></div>
  <div id="svcLogBox" class="${svcLogName?'':'hide'}"><h2 class="h" id="svcLogT" data-dyn></h2><div class="row"><button class="btn" id="svcLogR">${t('Refresh')}</button></div><pre class="log" id="svcLog" style="margin-top:10px"></pre></div>`;
  b.innerHTML=h;
  b.onclick=async e=>{
    const bt=e.target.closest('[data-a]');if(!bt)return;const n=bt.closest('[data-n]').dataset.n,a=bt.dataset.a;
    try{
      if(a=='log'){svcLogName=n;return svcLog()}
      if(a=='rm'){await post('/api/services/remove',{name:n});return sysServices()}
      if((a=='stop'||a=='restart')&&!await askConfirm(t(a=='stop'?'Stop service {0}?':'Restart service {0}?',n),{danger:a=='stop',ok:t(a=='stop'?'Stop':'Restart')}))return;
      await post('/api/services/'+encodeURIComponent(n)+'/'+a);okT();await sysServices();if(svcLogName==n)svcLog();
    }catch(err){}
  };
  $('#svcAdd').onclick=async()=>{const n=$('#svcNew').value.trim();if(!n)return;try{await post('/api/services/add',{name:n});sysServices()}catch(e){}};
  $('#svcLogR').onclick=svcLog;
  if(svcLogName)svcLog();
}
async function svcLog(){
  if(!svcLogName||!$('#svcLog'))return;$('#svcLogBox').classList.remove('hide');setT($('#svcLogT'),t('Log: {0}',svcLogName));
  try{const r=await getj('/api/services/'+encodeURIComponent(svcLogName)+'/log?lines=300'),p=$('#svcLog');p.textContent=r.log||t('(empty)');p.scrollTop=p.scrollHeight}catch(e){}
}

/* — docker & compose — */
let dkLog=null;
async function sysDocker(){
  const b=$('#sysBody'),r=await getj('/api/docker');
  if(!r.available){b.innerHTML=unavail(t('Docker is not installed on this server.'));return}
  let h=r.error?note(esc(terr(r.error)),'badm'):'';
  h+=`<h2 class="h">${t('Containers')}</h2><div class="list">`+(r.items.length?r.items.map(c=>{
    const on=c.state=='running';
    return `<div class="card" data-id="${esc(c.id)}" data-n="${esc(c.name)}"><div class="row">${dbg(on?'on':'')}<b>${esc(c.name)}</b><span style="color:var(--${on?'ok':'mut'})">${esc(c.status)}</span></div>
    <small>${esc(c.image)}${c.ports?' · '+esc(c.ports):''}</small>
    <div class="acts"><button class="btn grn" data-a="start">${t('Start')}</button><button class="btn yel2" data-a="stop">${t('Stop')}</button><button class="btn" data-a="restart">${t('Restart')}</button><button class="btn" data-a="log">${t('Logs')}</button></div></div>`}).join(''):`<span style="color:var(--mut)">${t('(none)')}</span>`)+'</div>';
  h+=`<h2 class="h">Docker Compose</h2><div class="list">`+(r.projects.length?r.projects.map(p=>`<div class="card" data-p="${esc(p.name)}"><div class="row"><b>${esc(p.name)}</b><span style="color:var(--mut)">${esc(p.status)}</span></div><small>${esc(p.files)}</small>
    <div class="acts"><button class="btn grn" data-a="up">${t('Up')}</button><button class="btn yel2" data-a="down">${t('Down')}</button><button class="btn" data-a="restart">${t('Restart')}</button><button class="btn" data-a="pull">${t('Pull images')}</button><button class="btn" data-a="logs">${t('Logs')}</button></div></div>`).join(''):`<span style="color:var(--mut)">${t('(none)')}</span>`)+'</div>';
  h+=`<div id="dkLogBox" class="${dkLog?'':'hide'}"><h2 class="h" id="dkLogT" data-dyn></h2><pre class="log" id="dkLogP"></pre></div>`;
  b.innerHTML=h;
  b.onclick=async e=>{
    const bt=e.target.closest('[data-a]');if(!bt)return;const a=bt.dataset.a,cc=bt.closest('[data-id]'),pp=bt.closest('[data-p]');
    try{
      if(cc){
        const id=cc.dataset.id;
        if(a=='log'){dkLog={t:cc.dataset.n,u:'/api/docker/'+encodeURIComponent(id)+'/log?lines=300'};return showDk()}
        if(a=='stop'&&!await askConfirm(t('Stop container {0}?',cc.dataset.n),{ok:t('Stop')}))return;
        await post('/api/docker/'+encodeURIComponent(id)+'/'+a);okT();sysDocker();
      }else if(pp){
        const n=pp.dataset.p;
        if(a=='logs'){const r=await(await post('/api/compose/'+encodeURIComponent(n)+'/logs')).json();dkLog={t:n,text:r.out};return showDk()}
        if(a=='down'&&!await askConfirm(t('Stop and remove containers of project {0}?',n),{ok:t('Down')}))return;
        await post('/api/compose/'+encodeURIComponent(n)+'/'+a);okT();sysDocker();
      }
    }catch(err){}
  };
  if(dkLog)showDk();
}
async function showDk(){
  if(!dkLog||!$('#dkLogP'))return;$('#dkLogBox').classList.remove('hide');setT($('#dkLogT'),t('Log: {0}',dkLog.t));
  try{const txt=dkLog.text!=null?dkLog.text:(await getj(dkLog.u)).log,p=$('#dkLogP');p.textContent=txt||t('(empty)');p.scrollTop=p.scrollHeight}catch(e){}
}

/* — backups — */
async function sysBackups(){
  const b=$('#sysBody'),list=await getj('/api/backups');
  b.innerHTML=`<p class="hint">Create a .tar.gz archive of any folder or of the panel configuration and download it.</p>
  <div style="display:grid;gap:10px;max-width:520px"><select class="tin" id="bkWhat"><option value="path">A folder (relative to home)</option><option value="config">Panel configuration (config.json)</option></select>
  <input class="tin" id="bkPath" placeholder="Folder, e.g. defeqov_host" autocapitalize="off">
  <label class="row" style="gap:8px"><input type="checkbox" id="bkEx" checked> <span>Skip venv, node_modules, __pycache__</span></label>
  <button class="btn pri" id="bkGo" style="justify-self:start">Create backup</button></div>
  <div id="bkWarn" class="warn hide">The configuration backup contains password hash, secrets and tokens — keep it private.</div>
  <h2 class="h">Backups</h2><div class="list" id="bkList"></div>`;
  tx(b);
  const render=l=>{$('#bkList').innerHTML=l.length?l.map(x=>`<div class="it" data-n="${esc(x.name)}"><span class="n">${esc(x.name)}</span><span class="acts"><a class="btn" href="/api/backups/dl?name=${encodeURIComponent(x.name)}">${t('Download')}</a><button class="btn bad" data-a="del">${t('Delete')}</button></span><span class="meta">${fdate(x.mtime)} &nbsp; ${fmt(x.size)}</span></div>`).join(''):`<span style="color:var(--mut)">${t('(none)')}</span>`};
  render(list);
  $('#bkWhat').onchange=()=>{const c=$('#bkWhat').value=='config';$('#bkPath').classList.toggle('hide',c);$('#bkWarn').classList.toggle('hide',!c)};
  $('#bkGo').onclick=async()=>{
    const what=$('#bkWhat').value,path=$('#bkPath').value.trim().replace(/^\/+|\/+$/g,'');
    try{const r=await(await post('/api/backups',{what,path,exclude:$('#bkEx').checked})).json();
      okT(t('Backup created ✔')+' '+fmt(r.size));render(await getj('/api/backups'));location.href='/api/backups/dl?name='+encodeURIComponent(r.name)}catch(e){}
  };
  $('#bkList').onclick=async e=>{
    const bt=e.target.closest('[data-a="del"]');if(!bt)return;const n=bt.closest('[data-n]').dataset.n;
    if(!await askConfirm(t('Delete backup {0}?',n)))return;
    try{await post('/api/backups/delete',{name:n});render(await getj('/api/backups'))}catch(err){}
  };
}

/* ═════════ Cron (inside Tasks) ═════════ */
let CRON={items:[],raw:'',available:true};
const CRON_PRE=[['@hourly','Every hour'],['@daily','Every day (00:00)'],['@weekly','Every week'],['@monthly','Every month'],['@reboot','At server start'],['*/5 * * * *','Every 5 minutes'],['*/15 * * * *','Every 15 minutes'],['0 3 * * *','Every day at 03:00'],['custom','Custom expression…']];
function cronHuman(s){
  const p=CRON_PRE.find(x=>x[0]==s);if(p&&p[0]!='custom')return t(p[1]);
  const m=s.match(/^\*\/(\d+) \* \* \* \*$/);if(m)return t('Every {0} minutes',m[1]);
  return '';
}
async function loadCron(){
  const b=$('#cronMain');let r;
  try{r=await getj('/api/cron')}catch(e){return}
  CRON=r;
  if(!r.available){b.innerHTML=unavail(t('crontab is not available on this server.'));return}
  let h=r.error?note(esc(terr(r.error)),'badm'):'';
  const jobs=r.items.map((x,i)=>({x,i})).filter(o=>o.x.kind=='job');
  h+='<div class="list">'+(jobs.length?jobs.map(({x,i})=>`<div class="card" data-i="${i}"><div class="row"><label class="row" style="gap:6px;cursor:pointer"><input type="checkbox" data-a="tog" ${x.enabled?'checked':''}> <code>${esc(x.schedule)}</code></label>${tag(cronHuman(x.schedule)||'—')}${x.enabled?'':tag(t('disabled'))}</div>
    <small>$ ${esc(x.cmd)}</small><div class="acts"><button class="btn" data-a="edit">${t('Edit')}</button><button class="btn bad" data-a="del">${t('Delete')}</button></div></div>`).join(''):`<span style="color:var(--mut)">${t('No cron jobs yet.')}</span>`)+'</div>';
  h+=`<h2 class="h">${t('Add a cron job')}</h2><div style="display:grid;gap:10px;max-width:640px"><select class="tin" id="cnPre">${CRON_PRE.map(p=>`<option value="${esc(p[0])}">${esc(t(p[1]))}${p[0]!='custom'?' — '+esc(p[0]):''}</option>`).join('')}</select>
    <input class="tin hide" id="cnCus" placeholder="${esc(t('Cron expression, e.g. 30 2 * * 1'))}" autocapitalize="off">
    <input class="tin" id="cnCmd" placeholder="${esc(t('Command, e.g. cd ~/bot && ./venv/bin/python job.py'))}" autocapitalize="off">
    <button class="btn pri" id="cnAdd" style="justify-self:start">${t('Add job')}</button></div>
    <details class="wf"><summary>${t('Raw crontab editor')}</summary><textarea class="tin" id="cnRaw" rows="9" spellcheck="false" style="margin-top:8px"></textarea><div class="bar2"><button class="btn" id="cnRawSave">${t('Save raw crontab')}</button></div><p class="hint">${t('Disabled jobs are stored as lines starting with #DISABLED#.')}</p></details>`;
  b.innerHTML=h;$('#cnRaw').value=r.raw||'';
  $('#cnPre').onchange=()=>$('#cnCus').classList.toggle('hide',$('#cnPre').value!='custom');
  b.onclick=async e=>{
    const el=e.target.closest('[data-a]'),card=e.target.closest('[data-i]');
    if(el&&card){const i=+card.dataset.i,a=el.dataset.a,it=CRON.items[i];
      if(a=='tog'){it.enabled=el.checked;return saveCron()}
      if(a=='del'){if(!await askConfirm(t('Delete this cron job?')))return;CRON.items.splice(i,1);return saveCron()}
      if(a=='edit'){const r2=await askForm(t('Edit cron job'),[{k:'s',label:t('Schedule'),value:it.schedule},{k:'c',label:t('Command'),value:it.cmd}]);if(!r2)return;it.schedule=r2.s.trim();it.cmd=r2.c.trim();return saveCron()}}
    if(e.target.id=='cnAdd'){
      const pre=$('#cnPre').value,s=(pre=='custom'?$('#cnCus').value:pre).trim(),c=$('#cnCmd').value.trim();
      if(!s||!c){toast(t('Schedule and command are required'),'bad');return}
      CRON.items.push({kind:'job',enabled:true,schedule:s,cmd:c});return saveCron();
    }
    if(e.target.id=='cnRawSave'){try{await post('/api/cron',{raw:$('#cnRaw').value});okT(t('Saved ✔'));loadCron()}catch(err){}}
  };
}
async function saveCron(){
  try{await post('/api/cron',{items:CRON.items});okT(t('Saved ✔'))}catch(e){}
  loadCron();
}

/* ═════════ Firewall (inside Network) ═════════ */
async function loadFw(){
  const b=$('#fwMain');let r;
  try{r=await getj('/api/ufw')}catch(e){return}
  if(!r.available){b.innerHTML=unavail(t('UFW firewall is not installed on this server.'));return}
  let h='';
  if(r.error)h+=note(esc(terr(r.error)),'badm');
  h+=`<div class="card"><div class="row">${dbg(r.active?'on':'')}<b>UFW</b><span style="color:var(--${r.active?'ok':'bad'})">${t(r.active?'active':'inactive')}</span></div>
    <div class="acts"><button class="btn ${r.active?'bad':'grn'}" id="fwTog">${t(r.active?'Disable firewall':'Enable firewall')}</button></div></div>`;
  h+=`<h2 class="h">${t('Rules')}</h2><div class="tbw"><table class="tb"><thead><tr><th>#</th><th>${t('To')}</th><th>${t('Action')}</th><th>${t('From')}</th><th></th></tr></thead><tbody>`+(r.rules.length?r.rules.map(x=>`<tr data-n="${x.num}"><td>${x.num}</td><td>${esc(x.to)}</td><td><span style="color:var(--${x.action=='ALLOW'||x.action=='LIMIT'?'ok':'bad'})">${esc(x.action)}${x.dir?' '+esc(x.dir):''}</span></td><td>${esc(x.from)}</td><td>${ic('trash','data-a="del"','ic',t('Delete'))}</td></tr>`).join(''):`<tr><td colspan="5" style="color:var(--mut)">${t('(none)')}</td></tr>`)+'</tbody></table></div>';
  h+=`<h2 class="h">${t('Add a rule')}</h2><div class="row" style="gap:8px;align-items:stretch"><select class="tin" id="fwA" style="width:auto"><option value="allow">${t('Allow')}</option><option value="deny">${t('Deny')}</option><option value="limit">${t('Limit')}</option></select>
    <input class="tin" id="fwP" placeholder="${esc(t('Port or range, e.g. 8080 or 8000:8100'))}" style="flex:1;min-width:140px" inputmode="numeric">
    <select class="tin" id="fwT" style="width:auto"><option>tcp</option><option>udp</option><option value="any">tcp+udp</option></select>
    <input class="tin" id="fwF" placeholder="${esc(t('From IP (optional)'))}" style="flex:1;min-width:130px" autocapitalize="off">
    <button class="btn pri" id="fwAdd">${t('Add rule')}</button></div>
    <p class="hint">${t('Make sure SSH (port {0}) stays allowed before enabling the firewall.',r.ssh||22)}</p>`;
  b.innerHTML=h;
  b.onclick=async e=>{
    try{
      if(e.target.closest('#fwTog')){
        const en=!r.active;
        if(!en&&!await askConfirm(t('Disable the firewall?'),{ok:t('Disable')}))return;
        try{await post('/api/ufw/toggle',{enable:en})}catch(err){return}
        okT();return loadFw();
      }
      if(e.target.closest('#fwAdd')){
        const port=$('#fwP').value.trim();if(!port){toast(t('Enter a port'),'bad');return}
        await post('/api/ufw/rule',{action:$('#fwA').value,port,proto:$('#fwT').value,src:$('#fwF').value.trim()});okT();return loadFw();
      }
      const d=e.target.closest('[data-a="del"]');
      if(d){const n=+d.closest('[data-n]').dataset.n;if(!await askConfirm(t('Delete firewall rule #{0}?',n)))return;await post('/api/ufw/delete',{num:n});okT();loadFw()}
    }catch(err){}
  };
  // enable-guard: server answers 409 e:ufw_ssh — offer a forced enable
  const tg=$('#fwTog');
  if(tg&&!r.active)tg.onclick=async()=>{
    try{await post('/api/ufw/toggle',{enable:true});okT();loadFw()}
    catch(err){}
  };
}

/* ═════════ files ═════════ */
let cur='',entries=[];
const BIN=/\.(db|sqlite3?|zip|gz|tgz|bz2|xz|7z|rar|jpe?g|png|gif|webp|ico|mp[34]|mkv|avi|mov|pdf|pyc|so|exe|bin|woff2?|ttf|otf)$/i;
function crumb(path,fileLast){
  const parts=path?path.split('/'):[];
  const base=ROOTP.split('/'),name=base.pop();
  let h=`<span style="color:var(--mut)">${esc(base.join('/'))}/</span>${ic('folder','','')}<a href="#/files">${esc(name)}</a>`,acc='';
  parts.forEach((p,i)=>{
    acc=join(acc,p);
    h+=(i==parts.length-1&&fileLast)?` / <span>${esc(p)}</span>`:` / <a href="#/files/${acc.split('/').map(encodeURIComponent).join('/')}">${esc(p)}</a>`;
  });
  return h;
}
async function loadDir(p){
  const [r,s]=await Promise.all([getj('/api/ls?path='+encodeURIComponent(p)),getj('/api/stats')]);
  cur=r.path;entries=r.items;
  $('#crumb').innerHTML=crumb(cur,false);
  $('#quota').innerHTML=t('{0}% full – {1} of {2} disk',`<b>${s.disk}</b>`,fmt(s.disk_used),fmt(s.disk_total));
  const dirs=[],files=[];const LIM=(($('#fileQ')||{}).value||SHOWALL)?1e9:200;let cut=0;
  entries.forEach((e,i)=>{
    if((e.dir?dirs.length:files.length)>=LIM){cut++;return}
    const common=ic('move','data-a="mv"','ic',t('Move'))+ic('copy','data-a="cp"','ic',t('Copy'))+ic('tag','data-a="ren"','ic',t('Rename'))+ic('trash','data-a="del"','ic',t('Delete'));
    if(e.dir){dirs.push(`<div class="it" data-i="${i}"><a class="n" data-a="open">${esc(e.name)}/</a><span class="acts">${common}</span></div>`)}
    else{
      const editable=e.size<=2000000&&!BIN.test(e.name),zip=/\.zip$/i.test(e.name);
      files.push(`<div class="it" data-i="${i}">${ic('file','','fi')}${editable?`<a class="n" data-a="edit">${esc(e.name)}</a>`:`<span class="n">${esc(e.name)}</span>`}
        <span class="acts">${ic('dl','data-a="dl"','ic',t('Download'))}${zip?ic('zip','data-a="unzip"','ic',t('Extract')):''}${editable?ic('edit','data-a="edit"','ic',t('Edit')):''}${common}</span>
        <span class="meta">${fdate(e.mtime)} &nbsp; ${fmt(e.size)}</span></div>`)}
  });
  $('#dirList').innerHTML=dirs.join('')||`<span style="color:var(--mut)">${t('(no directories)')}</span>`;
  $('#fileList').innerHTML=files.join('')||`<span style="color:var(--mut)">${t('(no files)')}</span>`;
  if(cut)$('#fileList').insertAdjacentHTML('beforeend',`<div class="bar2"><button class="btn" id="showAll">${t('Show all')} (+${cut})</button></div>`);
  applyFileFilter();
}
let SHOWALL=false;
$('#fileList').addEventListener('click',e=>{if(e.target.id=='showAll'){SHOWALL=true;loadDir(cur).then(()=>SHOWALL=false)}});
async function fileAct(e){
  const el=e.target.closest('[data-a]'),row=e.target.closest('.it');if(!el||!row)return;
  const it=entries[+row.dataset.i],path=join(cur,it.name),a=el.dataset.a;
  if(a=='open')go('files',path);
  else if(a=='edit')go('edit',path);
  else if(a=='dl')location.href='/api/download?path='+encodeURIComponent(path);
  else if(a=='unzip'){if(await askConfirm(t('Extract {0} here?',it.name),{danger:false})){el.style.opacity=.4;await post('/api/unzip',{path});loadDir(cur)}}
  else if(a=='ren'){const n=await askPrompt(t('New name:'),it.name);if(n&&n!=it.name){await post('/api/rename',{path,new:n});loadDir(cur)}}
  else if(a=='mv'||a=='cp'){const d=await askPrompt(t(a=='mv'?'Move {0} to folder (relative to home):':'Copy {0} to folder (relative to home):',it.name),cur);if(d!==null){await post(a=='mv'?'/api/move':'/api/copy',{path,dest:d.trim().replace(/^\/+|\/+$/g,'')});loadDir(cur)}}
  else if(a=='del'){if(await askConfirm(it.dir?t('Delete {0}/ and everything inside it?',it.name):t('Delete {0}?',it.name))){await post('/api/delete',{path});loadDir(cur)}}
}
$('#dirList').onclick=fileAct;$('#fileList').onclick=fileAct;
$('#ndirB').onclick=async()=>{const n=$('#ndir').value.trim();if(n){await post('/api/mkdir',{path:join(cur,n)});$('#ndir').value='';loadDir(cur)}};
$('#nfileB').onclick=async()=>{const n=$('#nfile').value.trim();if(n){await post('/api/write',{path:join(cur,n),content:''});$('#nfile').value='';loadDir(cur)}};
$('#hereCon').onclick=()=>{pendingCwd=cur;go('consoles')};
$('#ulB').onclick=()=>$('#ulIn').click();
function upload(f){return new Promise((res,rej)=>{
  const x=new XMLHttpRequest();
  x.open('PUT',`/api/upload?path=${encodeURIComponent(cur)}&name=${encodeURIComponent(f.name)}`);
  x.upload.onprogress=e=>{if(e.lengthComputable)$('#ulSt').textContent=t('Uploading {0} … {1}%',f.name,Math.round(e.loaded/e.total*100))};
  x.onload=()=>x.status<300?res():rej((()=>{try{return terr(JSON.parse(x.responseText).detail)}catch(e){return x.statusText}})());
  x.onerror=()=>rej('Network error');x.send(f)})}
$('#ulIn').onchange=async e=>{
  const fs=[...e.target.files];e.target.value='';
  for(const f of fs){try{await upload(f)}catch(err){alert(f.name+': '+err)}}
  $('#ulSt').textContent=t('200MiB maximum size');loadDir(cur);
};

/* ═════════ editor ═════════ */
let edPath=null;
async function openFile(p){
  edPath=p;edDirty=false;$('#edRun').classList.toggle('hide',!RUNNERS.test(p));$('#edPath').innerHTML=crumb(p,true);$('#edSt').textContent='';$('#edText').value='';
  try{$('#edText').value=(await getj('/api/read?path='+encodeURIComponent(p))).content}catch(e){go('files',dirname(p))}
}
$('#edSave').onclick=async()=>{await post('/api/write',{path:edPath,content:$('#edText').value});$('#edSt').textContent=t('Saved {0}',new Date().toLocaleTimeString())};
$('#edClose').onclick=()=>go('files',dirname(edPath||''));
$('#edText').addEventListener('keydown',e=>{
  if((e.ctrlKey||e.metaKey)&&e.key=='s'){e.preventDefault();$('#edSave').click()}
  if(e.key=='Tab'){e.preventDefault();const tt=e.target,s=tt.selectionStart;tt.value=tt.value.slice(0,s)+'    '+tt.value.slice(tt.selectionEnd);tt.selectionStart=tt.selectionEnd=s+4}
});

/* ═════════ consoles (persistent PTY sessions) ═════════ */
const KEYS={ctrlc:'\x03',ctrld:'\x04',tab:'\t',esc:'\x1b',up:'\x1b[A',down:'\x1b[B',right:'\x1b[C',left:'\x1b[D'};
let con=null,CONS=[];
const conName=c=>t(c.kind=='python'?'Python 3 console':'Bash console')+' #'+c.id.slice(0,4);
function send(m){if(con&&con.ws&&con.ws.readyState==1)con.ws.send(m)}
async function loadConsoles(){CONS=await getj('/api/consoles');renderConList();recLabel()}
function renderConList(){
  $('#conList').innerHTML=CONS.length?CONS.map(c=>`<div class="card ${con&&con.id==c.id?'cur':''}" data-id="${esc(c.id)}">
    <div class="row"><span class="dot ${c.alive?'on':''}"></span><b>${esc(conName(c))}</b><span style="color:var(--mut)">${t(c.alive?'running':'exited')}</span>${c.rec?'<span class="tag" style="color:var(--bad)">● REC</span>':''}</div>
    <small>/${esc(c.cwd)} · ${fdate(c.created)}${c.alive?' · '+c.procs+' '+t('processes')+' · '+fmt(c.rss)+(c.cmd?' · '+esc(c.cmd):''):''}</small>
    <div class="acts">${c.alive?`<button class="btn pri" data-c="open">${t('Open')}</button><button class="btn" data-c="restart">${t('Restart')}</button>`:''}<button class="btn bad" data-c="close">${t(c.alive?'Close console':'Remove')}</button></div></div>`).join(''):`<p style="color:var(--mut)">${t('No consoles yet.')}</p>`;
}
function detach(){
  if(!con)return;
  const c=con;con=null;try{c.ws&&c.ws.close()}catch(e){}try{c.term.dispose()}catch(e){}
  $('#termWrap').classList.add('hide');
}
function attach(id){
  if(typeof Terminal==='undefined'||typeof FitAddon==='undefined'){setTimeout(()=>attach(id),250);return}
  detach();
  const info=CONS.find(x=>x.id==id)||{kind:'bash',cwd:'',id};
  $('#termWrap').classList.remove('hide');$('#term').innerHTML='';if(selOn)setSel(false);
  const term=new Terminal({fontSize:TFS,cursorBlink:true,scrollback:10000,theme:{background:'#030603',foreground:'#d7f5d0',cursor:'#8cff1f',selectionBackground:'rgba(140,255,31,.3)'}});
  const fit=new FitAddon.FitAddon();term.loadAddon(fit);term.open($('#term'));fit.fit();
  con={id,term,fit,ws:null};
  $('#conInfo').textContent=conName(info)+' — /'+info.cwd;
  term.onData(d=>send('i'+d));
  term.onResize(({cols,rows})=>send('r'+cols+','+rows));
  term.attachCustomKeyEventHandler(ev=>{if(ev.type=='keydown'&&ev.ctrlKey&&ev.code=='KeyC'&&(ev.shiftKey||term.hasSelection())){copySel();return false}return true});
  connect();renderConList();recLabel();
}
function connect(){
  const c=con;if(!c)return;
  const ws=new WebSocket((location.protocol=='https:'?'wss://':'ws://')+location.host+'/ws/term?id='+encodeURIComponent(c.id));
  ws.binaryType='arraybuffer';c.ws=ws;let opened=false;
  ws.onopen=()=>{opened=true;send('r'+c.term.cols+','+c.term.rows);c.term.focus()};
  ws.onmessage=e=>c.term.write(new Uint8Array(e.data));
  ws.onclose=ev=>{
    if(con!==c||c.ws!==ws)return;
    c.term.write('\r\n'+t(ev.code==4001?'[process exited]':opened?'[connection closed — press Reconnect]':'[could not connect to the console]')+'\r\n');
    if(ev.code==4001)loadConsoles().catch(()=>{});
  };
}
async function newConsole(kind,cwd){
  try{const c=await(await post('/api/consoles',{kind,cwd:cwd||''})).json();await loadConsoles();attach(c.id)}catch(e){loadConsoles().catch(()=>{})}
}
async function showConsoles(){
  await loadConsoles();
  if(pendingCwd!==null){const c=pendingCwd;pendingCwd=null;await newConsole('bash',c);if(pendingCmd){const cm=pendingCmd;pendingCmd=null;setTimeout(()=>send('i'+cm+'\r'),900)}}
  else if(con)setTimeout(()=>{con.fit.fit();con.term.focus()},50);
}
$('#newBash').onclick=()=>newConsole('bash','');
$('#newPy').onclick=()=>newConsole('python','');
$('#conList').onclick=async e=>{
  const b=e.target.closest('[data-c]');if(!b)return;
  const id=b.closest('[data-id]').dataset.id,a=b.dataset.c;
  try{
    if(a=='open'){attach(id);return}
    if(con&&con.id==id)detach();
    if(a=='restart'){const n=await(await post('/api/consoles/'+id+'/restart')).json();await loadConsoles();attach(n.id);return}
    await post('/api/consoles/'+id+'/close');
  }catch(err){}
  loadConsoles().catch(()=>{});
};
$('#conReco').onclick=()=>{if(!con)return;try{con.ws.close()}catch(e){}con.term.reset();connect()};
$('#conClose').onclick=async()=>{if(!con)return;const id=con.id;detach();try{await post('/api/consoles/'+id+'/close')}catch(e){}loadConsoles().catch(()=>{})};
async function copySel(){if(!con)return;const s=con.term.getSelection();if(s)copyText(s)}
$('#conCopy').onclick=copySel;
$('#conPaste').onclick=async()=>{
  if(!con)return;
  let tt='';
  try{tt=await navigator.clipboard.readText()}catch(e){tt=(await askPrompt(t('Paste text here:')))||''}
  if(tt)con.term.paste(tt);
};
let HIST=[],hpos=-1;try{HIST=JSON.parse(localStorage.getItem('hist')||'[]')}catch(e){}
$('#conSend').onclick=()=>{
  const i=$('#conLine');if(!con)return;const v=i.value;send('i'+v+'\r');
  if(v.trim()){HIST=HIST.filter(x=>x!=v);HIST.push(v);HIST=HIST.slice(-100);try{localStorage.setItem('hist',JSON.stringify(HIST))}catch(e){}}
  hpos=-1;i.value='';
};
$('#conLine').addEventListener('keydown',e=>{
  const i=e.target;
  if(e.key=='Enter'){e.preventDefault();$('#conSend').click()}
  else if(e.key=='ArrowUp'&&HIST.length){e.preventDefault();hpos=hpos<0?HIST.length-1:Math.max(0,hpos-1);i.value=HIST[hpos]}
  else if(e.key=='ArrowDown'&&hpos>=0){e.preventDefault();hpos++;if(hpos>=HIST.length){hpos=-1;i.value=''}else i.value=HIST[hpos]}
});
$$('.keys [data-k]').forEach(b=>b.onclick=()=>{send('i'+KEYS[b.dataset.k]);if(con)con.term.focus()});
window.addEventListener('resize',()=>{if(con&&!$('#p-consoles').classList.contains('hide'))con.fit.fit()});

/* ═════════ console & editor helpers ═════════ */
async function copyText(s){
  try{await navigator.clipboard.writeText(s)}catch(e){
    const a=document.createElement('textarea');a.value=s;a.style.cssText='position:fixed;opacity:0;top:0';document.body.appendChild(a);a.select();try{document.execCommand('copy')}catch(_){}a.remove()}
  toast(t('Copied ✔'));
}
let TFS=13;try{TFS=+localStorage.getItem('tfs')||13}catch(e){}
let selOn=false,full=false,edDirty=false;
const RUNNERS=/\.(py|sh|js)$/i;
function bufText(){
  if(!con)return'';const b=con.term.buffer.active,L=[];
  for(let i=0;i<b.length;i++){const l=b.getLine(i);if(!l)continue;const s=l.translateToString(true);if(l.isWrapped&&L.length)L[L.length-1]+=s;else L.push(s)}
  while(L.length&&!L[L.length-1].trim())L.pop();return L.join('\n');
}
function conLabels(){const a=$('#conSelT'),b=$('#conFullT');if(a)a.textContent=t(selOn?'Terminal':'Select text');if(b)b.textContent=t(full?'Exit fullscreen':'Fullscreen')}
function setSel(on){
  selOn=on;const v=$('#selView');v.classList.toggle('hide',!on);$('#term').classList.toggle('hide',on);
  if(on){v.textContent=bufText();v.scrollTop=v.scrollHeight}
  else if(con)setTimeout(()=>{con.fit.fit();con.term.focus()},30);
  conLabels();
}
function setFull(on,fromPop){
  if(on===full)return;full=on;
  $('#termWrap').classList.toggle('tfull',on);document.body.style.overflow=on?'hidden':'';
  if(on)history.pushState({tf:1},'');else if(!fromPop&&history.state&&history.state.tf)history.back();
  conLabels();setTimeout(()=>{if(con&&!selOn){con.fit.fit();con.term.focus()}},90);
}
window.addEventListener('popstate',()=>{if(full)setFull(false,true)});
if(window.visualViewport){const f=()=>{document.documentElement.style.setProperty('--vh',visualViewport.height+'px');if(con&&!$('#p-consoles').classList.contains('hide'))con.fit.fit()};visualViewport.addEventListener('resize',f);f()}
function setFs(d){TFS=clamp(TFS+d,9,24);try{localStorage.setItem('tfs',TFS)}catch(e){}if(con){con.term.options.fontSize=TFS;con.fit.fit()}}
$('#conFontM').onclick=()=>setFs(-1);$('#conFontP').onclick=()=>setFs(1);
$('#conAll').onclick=()=>{const s=bufText();if(s)copyText(s)};
$('#conSel').onclick=()=>{if(con)setSel(!selOn)};
$('#conFull').onclick=()=>setFull(!full);
$('#conClear').onclick=()=>{if(!con)return;send('i\x0c');con.term.clear();con.term.focus()};
$('#term').addEventListener('mouseup',()=>{if(con&&matchMedia('(pointer:fine)').matches){const s=con.term.getSelection();if(s&&s.trim())copyText(s)}});

/* saved commands */
const SNIP0=['ls -la','pwd','git pull','pip install -r requirements.txt','python3 bot.py','tail -n 50 -f ','df -h','free -h'];
let SNIPS=SNIP0;try{const x=JSON.parse(localStorage.getItem('snips')||'null');if(Array.isArray(x))SNIPS=x}catch(e){}
function renderSnips(){$('#snips').innerHTML=SNIPS.map((s,i)=>`<span class="chip" data-i="${i}"><a>${esc(s)}</a><b data-x>×</b></span>`).join('')}
function saveSnips(){try{localStorage.setItem('snips',JSON.stringify(SNIPS))}catch(e){}renderSnips()}
$('#snips').onclick=e=>{
  const c=e.target.closest('.chip');if(!c)return;const i=+c.dataset.i;
  if(e.target.closest('[data-x]')){SNIPS.splice(i,1);saveSnips()}
  else{const inp=$('#conLine');inp.value=SNIPS[i];inp.focus()}
};
$('#conSnip').onclick=()=>{
  const v=$('#conLine').value.trim();if(!v){toast(t('Type a command first'));return}
  if(!SNIPS.includes(v)){SNIPS.push(v);saveSnips()}toast(t('Saved ✔'));
};
renderSnips();

/* editor */
const edEl=$('#edText');
let EFS=13;try{EFS=+localStorage.getItem('edfs')||13}catch(e){}
let EWRAP=false;try{EWRAP=localStorage.getItem('edwrap')=='1'}catch(e){}
function edStyle(){edEl.style.fontSize=EFS+'px';edEl.style.whiteSpace=EWRAP?'pre-wrap':'pre'}
function updPos(){
  const v=edEl.value.slice(0,edEl.selectionStart),ln=v.split('\n').length,col=v.length-v.lastIndexOf('\n');
  $('#edPos').textContent=(edDirty?'● ':'')+t('Line')+' '+ln+', '+t('Col')+' '+col;
}
edStyle();
$('#edFm').onclick=()=>{EFS=clamp(EFS-1,9,26);try{localStorage.setItem('edfs',EFS)}catch(e){}edStyle()};
$('#edFp').onclick=()=>{EFS=clamp(EFS+1,9,26);try{localStorage.setItem('edfs',EFS)}catch(e){}edStyle()};
$('#edWrap').onclick=()=>{EWRAP=!EWRAP;try{localStorage.setItem('edwrap',EWRAP?'1':'0')}catch(e){}edStyle()};
edEl.addEventListener('input',()=>{edDirty=true;updPos()});
['keyup','click','focus'].forEach(ev=>edEl.addEventListener(ev,updPos));
edEl.addEventListener('keydown',e=>{
  if(e.key==='Enter'&&!e.ctrlKey&&!e.metaKey&&!e.shiftKey&&!e.altKey){
    const ta=e.target,s=ta.selectionStart,v=ta.value,ls=v.lastIndexOf('\n',s-1)+1,line=v.slice(ls,s);
    const txt='\n'+line.match(/^[ \t]*/)[0]+(/[:{(\[]\s*$/.test(line)?'    ':'');
    e.preventDefault();
    if(!document.execCommand('insertText',false,txt))ta.setRangeText(txt,s,ta.selectionEnd,'end');
    edDirty=true;updPos();
  }
});
const _edSave=$('#edSave').onclick;
$('#edSave').onclick=async()=>{try{await _edSave();edDirty=false;updPos()}catch(e){}};
const _edClose=$('#edClose').onclick;
$('#edClose').onclick=async()=>{if(edDirty&&!await askConfirm(t('Discard unsaved changes?')))return;edDirty=false;_edClose()};
$('#edRun').onclick=async()=>{
  if(!edPath)return;
  if(edDirty){await $('#edSave').onclick();if(edDirty)return}
  const base=edPath.split('/').pop(),q="'"+base.replace(/'/g,"'\\''")+"'";
  pendingCmd=(/\.py$/i.test(base)?'python3 ':/\.sh$/i.test(base)?'bash ':'node ')+q;
  pendingCwd=dirname(edPath);edDirty=false;go('consoles');
};
window.addEventListener('beforeunload',e=>{if(edDirty){e.preventDefault();e.returnValue=''}});

/* ═════════ v5 UI: tabs · security · AI & activity · filters ═════════ */
document.addEventListener('click',e=>{const b=e.target.closest('[data-copy]');if(b)copyText(b.dataset.copy)});
function applyFilter(inp,box,row){
  const q=($(inp).value||'').trim().toLowerCase();
  $(box).querySelectorAll(row).forEach(r=>r.classList.toggle('hide',!!q&&!r.textContent.toLowerCase().includes(q)));
}

/* ═════════ DefeQov Remote AI ═════════ */
const RAITABS=[['dash','Dashboard'],['mcp','MCP Server'],['agent','Agent'],['conn','Connections'],['perm','Permissions'],['logs','Activity Logs'],['sec','Security']];
let RAI={s:null};

async function loadRemote(rest){
  const tab=RAITABS.some(x=>x[0]==rest)?rest:'dash';
  curTab.remote=tab;
  $('#raiTabs').innerHTML=ttab('remote',RAITABS,tab);
  const s=await getj('/api/remote-ai/status');RAI.s=s;
  const b=$('#raiBody');
  const on=s.enabled&&s.has_token;
  if(tab=='dash'){
    b.innerHTML=`<div class="dg" style="grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin-bottom:14px">
      <div class="tile"><small>${t('MCP status')}</small><div class="v s" style="color:var(--${on?'ok':'mut'})">${t(on?'Running':'Stopped')}</div></div>
      <div class="tile"><small>${t('Pending approvals')}</small><div class="v s">${s.pending_count}</div></div>
      <div class="tile"><small>${t('Tool calls')}</small><div class="v s">${(s.state&&s.state.calls)||0}</div></div>
      <div class="tile"><small>${t('Last tool')}</small><div class="v s" style="font-size:.95rem">${esc((s.state&&s.state.last_tool)||'—')}</div></div>
    </div>
    <div class="card"><div class="row">${dbg(on?'on':'')}<b>DefeQov Remote AI</b><span style="color:var(--${on?'ok':'mut'})">${t(on?'enabled':'disabled')}</span></div>
    <p class="hint">${t('Controlled MCP gateway for ChatGPT and other agents. Dangerous actions wait for your approval.')}</p>
    <div class="acts">
      <button class="btn ${on?'yel2':'pri'}" id="raiTog">${t(on?'Disable MCP':'Enable MCP')}</button>
      <button class="btn" id="raiTest">${t('Test tools')}</button>
      <a class="btn" href="#/remote/perm">${t('Review approvals')} (${s.pending_count})</a>
    </div></div>
    <h2 class="h">${t('Quick connect')}</h2>
    <div class="card"><label class="fl">MCP Endpoint</label><div class="ig"><input readonly value="${esc(s.mcp_endpoint)}" onclick="this.select()"><button data-copy="${esc(s.mcp_endpoint)}">${t('Copy')}</button></div>
    <p class="hint">${t('Use HTTPS in production. Create a token under Connections, then configure your MCP client / ChatGPT connector with the endpoint and Bearer token.')}</p></div>`;
    $('#raiTog').onclick=async()=>{
      if(on){if(!await askConfirm(t('Disable Remote AI / MCP?')))return;await post('/api/remote-ai/config',{enabled:false});okT();return loadRemote('dash')}
      if(!s.has_token){go('remote','conn');toast(t('Create an MCP token first'),'bad');return}
      await post('/api/remote-ai/config',{enabled:true});okT();loadRemote('dash');
    };
    $('#raiTest').onclick=async()=>{try{const r=await(await post('/api/remote-ai/test')).json();okT(JSON.stringify(r.result||r));}catch(e){}};
  }
  else if(tab=='mcp'){
    b.innerHTML=`<div class="card"><div class="row">${dbg(on?'on':'')}<b>MCP Server</b><span style="color:var(--${on?'ok':'bad'})">${t(on?'Running':'Stopped')}</span></div>
      <small>${esc(s.protocol)}</small>
      <div class="acts"><button class="btn grn" id="raiStart">${t('Start')}</button><button class="btn yel2" id="raiStop">${t('Stop')}</button><button class="btn" id="raiRestart">${t('Restart')}</button><button class="btn" id="raiPing">${t('Test connection')}</button></div>
      ${s.state&&s.state.last_error?`<div class="warn badm">${esc(s.state.last_error)}</div>`:''}
    </div>
    <h2 class="h">${t('Endpoint')}</h2>
    <div class="card"><code class="sec">${esc(s.mcp_endpoint)}</code>
      <p class="hint">POST JSON-RPC · methods: initialize, tools/list, tools/call, ping</p>
      <p class="hint">SSE (optional): <code>${esc(s.mcp_sse)}</code></p>
    </div>
    <h2 class="h">${t('Available tools')}</h2>
    <div class="list">${(s.tools||[]).map(n=>`<div class="it"><span class="n"><code>${esc(n)}</code></span><span class="meta">${(s.approval_tools||[]).includes(n)?t('requires approval'):t('safe')}</span></div>`).join('')}</div>`;
    const setEn=async(en)=>{if(en&&!s.has_token){toast(t('Create an MCP token first'),'bad');go('remote','conn');return}await post('/api/remote-ai/config',{enabled:!!en});okT();loadRemote('mcp')};
    $('#raiStart').onclick=()=>setEn(true);$('#raiStop').onclick=()=>setEn(false);
    $('#raiRestart').onclick=async()=>{await post('/api/remote-ai/config',{enabled:false});await post('/api/remote-ai/config',{enabled:true});okT(t('Restarted ✔'));loadRemote('mcp')};
    $('#raiPing').onclick=async()=>{try{const r=await(await post('/api/remote-ai/test')).json();okT(t('OK')+' · '+(r.result?r.result.version:''))}catch(e){}};
  }
  else if(tab=='agent'){
    b.innerHTML=`<div class="card"><div class="row">${dbg(on?'on':'')}<b>${t('Agent on this VPS')}</b></div>
      <p class="hint">${t('The MCP agent runs inside the panel process (same user as the panel — not root unless you started the panel as root). It never receives unrestricted shell access.')}</p>
      <div class="list">
        <div class="it"><span class="n">${t('Process')}</span><span class="meta">panel / uvicorn</span></div>
        <div class="it"><span class="n">${t('User')}</span><span class="meta" id="raiUser">…</span></div>
        <div class="it"><span class="n">${t('Home root')}</span><span class="meta">${esc(ME&&ME.root?ME.root:'—')}</span></div>
        <div class="it"><span class="n">${t('Last call')}</span><span class="meta">${s.state&&s.state.last_call?fdate(s.state.last_call):'—'}</span></div>
        <div class="it"><span class="n">${t('Calls total')}</span><span class="meta">${(s.state&&s.state.calls)||0}</span></div>
      </div>
    </div>
    <div class="warn">${t('ChatGPT connection becomes possible only after you publish this endpoint over HTTPS and register it as a Custom Connector / MCP server in ChatGPT (when supported for your account). This panel does not fake a live ChatGPT session.')}</div>`;
    getj('/api/me').then(m=>{const e=$('#raiUser');if(e)e.textContent=m.user||'—'}).catch(()=>{});
  }
  else if(tab=='conn'){
    b.innerHTML=`<h2 class="h">${t('Authentication')}</h2>
    <div class="card"><div class="row">${dbg(s.has_token?'on':'')}<b>${t('MCP Bearer token')}</b><span class="hint">${s.token_hint?esc(s.token_hint):t('not created')}</span></div>
      <p class="hint">${t('The full token is shown only once when created. Store it in your MCP client secrets. It is never written to logs.')}</p>
      <div class="acts"><button class="btn pri" id="raiTok">${t(s.has_token?'Rotate token':'Create token')}</button>${s.has_token?`<button class="btn bad" id="raiRev">${t('Revoke token')}</button>`:''}</div>
      <div id="raiTokBox" class="hide" style="margin-top:10px"></div>
    </div>
    <h2 class="h">${t('How to connect')}</h2>
    <div class="card"><ol style="margin:0;padding-left:1.2rem;line-height:1.6">
      <li>${t('Create or rotate an MCP token above.')}</li>
      <li>${t('Ensure the panel is reachable via HTTPS (Caddy / install).')}</li>
      <li>${t('In your MCP client set URL to the endpoint and Authorization: Bearer &lt;token&gt;.')}</li>
      <li>${t('For ChatGPT: use Custom Connector / MCP when available, paste endpoint + token, then test tools/list.')}</li>
    </ol>
    <label class="fl" style="margin-top:10px">Endpoint</label><div class="ig"><input readonly value="${esc(s.mcp_endpoint)}" onclick="this.select()"><button data-copy="${esc(s.mcp_endpoint)}">${t('Copy')}</button></div>
    <pre class="log" style="margin-top:10px">curl -sS ${esc(s.mcp_endpoint)} \\
  -H "Authorization: Bearer pnl_mcp_…" \\
  -H "Content-Type: application/json" \\
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'</pre>
    </div>`;
    $('#raiTok').onclick=async()=>{
      if(s.has_token&&!await askConfirm(t('Rotate token? The old token stops working immediately.')))return;
      const r=await(await post('/api/remote-ai/token')).json();
      const box=$('#raiTokBox');box.classList.remove('hide');
      box.innerHTML=`<div class="warn okm">${t('Copy this token now — it will not be shown again.')}</div>
        <code class="sec" style="display:block;word-break:break-all">${esc(r.token)}</code>
        <div class="bar2"><button class="btn" data-copy="${esc(r.token)}">${t('Copy token')}</button></div>`;
      okT();
    };
    const rv=$('#raiRev');if(rv)rv.onclick=async()=>{if(!await askConfirm(t('Revoke MCP token and disable Remote AI?')))return;await post('/api/remote-ai/token/revoke');okT();loadRemote('conn')};
  }
  else if(tab=='perm'){
    const ap=await getj('/api/remote-ai/approvals');
    const pending=(ap.items||[]).filter(x=>x.status=='pending');
    const done=(ap.items||[]).filter(x=>x.status!='pending').slice(0,30);
    b.innerHTML=`<div class="card"><label class="row" style="gap:8px"><input type="checkbox" id="raiAppr" ${s.require_approval?'checked':''}><span>${t('Require approval for dangerous tools')}</span></label>
      <p class="hint">${t('When enabled: write/edit/exec/restart/backup wait here until you Approve or Reject.')}</p>
      <button class="btn pri" id="raiApprSave">${t('Save')}</button></div>
    <h2 class="h">${t('Pending')} (${pending.length})</h2>
    <div class="list" id="raiPend">${pending.length?pending.map(x=>`<div class="card" data-id="${esc(x.id)}"><div class="row"><b>${esc(x.tool)}</b><span class="hint">${fdate(x.t)} · ${esc(x.ip||'')}</span></div>
      <pre class="log" style="max-height:120px">${esc(JSON.stringify(x.args||{},null,2))}</pre>
      <div class="acts"><button class="btn grn" data-a="approve">${t('Approve')}</button><button class="btn bad" data-a="reject">${t('Reject')}</button></div></div>`).join(''):`<span style="color:var(--mut)">${t('(none)')}</span>`}</div>
    <h2 class="h">${t('Recent decisions')}</h2>
    <div class="list">${done.length?done.map(x=>`<div class="it"><span class="n">${esc(x.tool)} · ${esc(x.status)}</span><span class="meta">${fdate(x.t)}</span></div>`).join(''):`<span style="color:var(--mut)">${t('(none)')}</span>`}</div>`;
    $('#raiApprSave').onclick=async()=>{await post('/api/remote-ai/config',{require_approval:$('#raiAppr').checked});okT();};
    $('#raiPend').onclick=async e=>{
      const bt=e.target.closest('[data-a]');if(!bt)return;const id=bt.closest('[data-id]').dataset.id,a=bt.dataset.a;
      if(a=='reject'&&!await askConfirm(t('Reject this request?')))return;
      if(a=='approve'&&!await askConfirm(t('Approve and execute this action?')))return;
      try{const r=await(await post('/api/remote-ai/approvals',{id,action:a})).json();okT(a=='approve'?(r.exec&&r.exec.ok?t('Executed ✔'):t('Approved (see result)')):t('Rejected'));loadRemote('perm')}catch(err){}
    };
  }
  else if(tab=='logs'){
    b.innerHTML=`<div class="filt"><input class="tin" id="raiQ" placeholder="${esc(t('Search activity…'))}" autocapitalize="off"><button class="btn" id="raiLR">${t('Refresh')}</button></div>
      <div class="tbw"><table class="tb"><thead><tr><th>${t('Time')}</th><th>${t('Who')}</th><th>${t('Tool')}</th><th>${t('Details')}</th><th></th><th>IP</th></tr></thead><tbody id="raiTb"></tbody></table></div>`;
    const load=async()=>{
      const r=await qj('/api/remote-ai/activity?limit=150&q='+encodeURIComponent(($('#raiQ').value||'').trim()));
      setH($('#raiTb'),(r.items||[]).length?r.items.map(x=>`<tr><td>${fdate(x.t)}</td><td>${esc(x.actor)}</td><td>${esc(x.tool)}</td><td class="cmd" title="${esc(x.detail)}">${esc(x.detail)}</td><td>${x.ok?'<span style="color:var(--ok)">✔</span>':'<span style="color:var(--bad)">✕</span>'}</td><td>${esc(x.ip||'')}</td></tr>`).join(''):`<tr><td colspan="6" style="color:var(--mut)">${t('(none)')}</td></tr>`);
    };
    $('#raiLR').onclick=load;$('#raiQ').oninput=()=>{clearTimeout(b._t);b._t=setTimeout(load,250)};load();
  }
  else if(tab=='sec'){
    b.innerHTML=`<div class="card"><p class="hint">${t('Security defaults for DefeQov Remote AI')}</p>
      <ul style="margin:0;padding-left:1.2rem;line-height:1.55">
        <li>${t('HTTPS recommended (Caddy automatic certificates).')}</li>
        <li>${t('Strong Bearer token (shown once).')}</li>
        <li>${t('Rate limiting per IP.')}</li>
        <li>${t('Path jail under panel home; secrets and ~/.ssh blocked.')}</li>
        <li>${t('Shell commands restricted to an allowlist (no pipes/redirects).')}</li>
        <li>${t('Dangerous tools require admin approval.')}</li>
        <li>${t('All MCP actions are audited.')}</li>
      </ul>
    </div>
    <h2 class="h">${t('Command allowlist')}</h2>
    <div class="card"><textarea class="tin" id="raiCmd" rows="10" spellcheck="false" autocapitalize="off">${esc((s.cmd_allow||[]).join('\n'))}</textarea>
      <div class="bar2"><button class="btn pri" id="raiCmdSave">${t('Save allowlist')}</button></div>
      <p class="hint">${t('One prefix per line. Commands must match exactly or start with the prefix + space. Metacharacters ; && || | \` $() are rejected.')}</p>
    </div>
    <h2 class="h">${t('Blocked path patterns')}</h2>
    <div class="card"><textarea class="tin" id="raiBlk" rows="6" spellcheck="false">${esc((s.blocked_globs||[]).join('\n'))}</textarea>
      <div class="bar2"><button class="btn pri" id="raiBlkSave">${t('Save')}</button></div></div>
    <h2 class="h">${t('Limits')}</h2>
    <div class="card" style="display:grid;gap:8px;max-width:420px">
      <label class="fl">${t('Requests per minute (per IP)')}</label><input class="tin" type="number" id="raiRate" value="${s.rate_per_min}" min="5" max="600">
      <label class="fl">${t('Max read size (bytes)')}</label><input class="tin" type="number" id="raiMr" value="${s.max_read_bytes}">
      <label class="fl">${t('Max write size (bytes)')}</label><input class="tin" type="number" id="raiMw" value="${s.max_write_bytes}">
      <button class="btn pri" id="raiLimSave" style="justify-self:start">${t('Save')}</button>
    </div>`;
    $('#raiCmdSave').onclick=async()=>{await post('/api/remote-ai/config',{cmd_allow:$('#raiCmd').value.split('\n')});okT();};
    $('#raiBlkSave').onclick=async()=>{await post('/api/remote-ai/config',{blocked_globs:$('#raiBlk').value.split('\n')});okT();};
    $('#raiLimSave').onclick=async()=>{await post('/api/remote-ai/config',{rate_per_min:+$('#raiRate').value,max_read_bytes:+$('#raiMr').value,max_write_bytes:+$('#raiMw').value});okT();};
  }
}


/* ═════════ Google Drive ═════════ */
const DRV={s:null,devT:null,sig:''};
const drvDur=s=>s>=3600?Math.floor(s/3600)+'h '+Math.floor(s%3600/60)+'m':s>=60?Math.floor(s/60)+'m '+(s%60)+'s':s+'s';
async function loadDrive(){const s=await getj('/api/drive/status');DRV.s=s;drvRender(s)}
function drvProgHtml(r){
  const p=r.total?Math.round(r.done/r.total*100):0;
  return`<div class="bar"><i id="drvBar" style="width:${p}%"></i></div>
  <small id="drvCnt">${t('Backing up…')} ${r.done}/${r.total} · +${r.up} ·${r.err?' !'+r.err+' ·':''} </small><small id="drvCur" style="word-break:break-all">${esc(r.cur||'')}</small>
  <div class="bar2"><button class="btn bad" id="drvCancel">${t('Cancel')}</button></div>`;
}
function drvProg(s){
  const r=s.run,p=r.total?Math.round(r.done/r.total*100):0,b=$('#drvBar');if(!b)return;
  b.style.width=p+'%';$('#drvCnt').textContent=t('Backing up…')+' '+r.done+'/'+r.total+' · +'+r.up+(r.err?' · !'+r.err:'');$('#drvCur').textContent=r.cur||'';
}
function drvRender(s){
  const r=s.run,l=s.last;DRV.sig=r.running+'|'+(l?l.ts:0)+'|'+s.connected;
  let h='';
  if(!s.connected){
    h+=`<h2 class="h">${t('Connect Google Drive')}</h2><div class="card"><small>${t('Create an OAuth client of type "TVs and Limited Input devices" in Google Cloud Console, enable the Google Drive API, then paste the keys here.')}</small>
    <label class="fl">Client ID</label><input class="tin" id="drvCid" value="${esc(s.client_id)}" autocomplete="off" spellcheck="false" autocapitalize="off">
    <label class="fl">Client secret</label><input class="tin" id="drvCsec" type="password" placeholder="${s.has_secret?'••••••••':''}" autocomplete="off">
    <div class="bar2"><button class="btn pri" id="drvConn">${t('Connect Google Drive')}</button></div><div id="drvDev" class="hide"></div></div>`;
  }else{
    h+=`<h2 class="h">Google Drive</h2><div class="card"><div class="row"><span class="dot on"></span><b>${t('Connected')}</b><span class="hint">${esc(s.email||'')}</span><span class="sp"></span><button class="btn bad" id="drvDisc">${t('Disconnect')}</button></div>
    <div id="drvRunBox" style="margin-top:8px">`+(r.running?drvProgHtml(r):
      `<div class="bar2"><button class="btn pri" id="drvRun">☁ ${t('Back up now')}</button></div>
      <small>${t('Last backup')}: ${l?fdate(l.ts)+' — +'+l.up+' ='+l.skip+(l.err?' !'+l.err:'')+' · '+fmt(l.bytes)+' · '+drvDur(l.secs):'—'}</small>
      <small>${s.next?t('Next automatic backup')+': '+fdate(s.next)+' ('+esc(s.tz)+')':t('Automatic backup is off')}</small>
      <small>${s.tracked} ${t('files on Drive')} · ${fmt(s.tracked_bytes)}</small>`)+`</div></div>`;
    h+=`<h2 class="h">${t('What to back up')}</h2><div class="list">`+(s.sources.length?s.sources.map(x=>`<div class="it">${ic('folder','','fi')}<span class="n">/${esc(x.path)||t('Home folder')}</span><span class="acts">${ic('trash','data-a="rm" data-p="'+esc(x.path)+'"','ic',t('Remove from backup'))}</span></div>`).join(''):`<span class="hint">${t('Nothing selected yet — add the folders and files you want on Drive.')}</span>`)
      +`</div><div class="bar2"><button class="btn" id="drvAdd">＋ ${t('Add folder or file')}</button></div>
    <p class="hint">${t('Only changed files are uploaded; each file keeps its last {0} versions. The panel secrets and ~/.ssh are never uploaded.',s.keep)}</p>`;
    const hh=String(s.hour).padStart(2,'0')+':'+String(s.minute).padStart(2,'0');
    h+=`<h2 class="h">${t('Schedule and rules')}</h2><div class="card wf">
    <label class="row" style="gap:8px"><input type="checkbox" id="drvEn" ${s.enabled?'checked':''}><span>${t('Automatic backup every day')}</span></label>
    <label class="fl">${t('Time')} (${esc(s.tz)})</label><input class="tin" type="time" id="drvTime" value="${hh}" style="max-width:150px">
    <label class="fl">${t('Versions to keep per file')}</label><input class="tin" type="number" min="1" max="10" id="drvKeep" value="${s.keep}" style="max-width:150px">
    <label class="fl">${t('Skip files larger than (MB)')}</label><input class="tin" type="number" min="1" max="5000" id="drvMax" value="${s.max_mb}" style="max-width:150px">
    <label class="fl">${t('Folder name on Drive')}</label><input class="tin" id="drvFold" value="${esc(s.folder_name)}" placeholder="Alita Backup - ${esc(ME.host||'server')}" spellcheck="false">
    <label class="row" style="gap:8px;margin-top:8px"><input type="checkbox" id="drvDel" ${s.mirror_delete?'checked':''}><span>${t('Move files deleted on the server to Drive trash')}</span></label>
    <label class="fl">${t('Exclude (one pattern per line)')}</label><textarea class="tin" id="drvEx" rows="5" spellcheck="false" autocapitalize="off">${esc((s.excludes||[]).join('\n'))}</textarea>
    <div class="bar2"><button class="btn pri" id="drvSave">${t('Save')}</button></div></div>`;
    h+=`<h2 class="h">${t('History')}</h2><div class="tbw"><table class="tb"><tr><th>${t('Time')}</th><th>${t('Type')}</th><th>${t('Uploaded')}</th><th>${t('Unchanged')}</th><th>${t('Errors')}</th><th>${t('Size')}</th><th>${t('Duration')}</th></tr>`
      +(s.hist.length?s.hist.map(x=>`<tr><td>${fdate(x.ts)}</td><td>${t(x.trigger=='auto'?'Automatic':'Manual')}</td><td>${x.up}</td><td>${x.skip}</td><td>${x.err}</td><td>${fmt(x.bytes)}</td><td>${drvDur(x.secs)}${x.msg?' · '+esc(x.msg):''}</td></tr>`).join(''):'<tr><td colspan="7">—</td></tr>')
      +`</table></div><details id="drvLogD" style="margin-top:10px"><summary>${t('Log')}</summary><pre class="log" id="drvLog"></pre></details>`;
  }
  setH($('#drvMain'),h);
}
async function drvConnect(){
  const cid=$('#drvCid').value.trim(),sec=$('#drvCsec').value.trim();
  await post('/api/drive/config',{client_id:cid,client_secret:sec||undefined});
  const r=await(await post('/api/drive/connect/start')).json();
  const d=$('#drvDev');d.classList.remove('hide');
  d.innerHTML=`<p>${t('1. Open this page on any device:')} <a href="${esc(r.url)}" target="_blank" rel="noopener">${esc(r.url)}</a></p><p>${t('2. Enter this code:')}</p><div class="drv-code">${esc(r.user_code)}</div><p class="hint">${t('Waiting for confirmation…')}</p>`;
  clearInterval(DRV.devT);
  DRV.devT=setInterval(async()=>{
    try{
      const p=await qj('/api/drive/connect/poll');
      if(p.status=='ok'){clearInterval(DRV.devT);okT(t('Google Drive connected ✔'));loadDrive()}
      else if(p.status=='denied'||p.status=='expired'||p.status=='error'){clearInterval(DRV.devT);toast(t(p.status=='denied'?'Access was denied':p.status=='expired'?'The code expired — try again':'Error')+(p.msg?': '+p.msg:''),'bad')}
    }catch(e){}
  },Math.max(3,r.interval)*1000);
}
function drvPicker(){
  const w=document.createElement('div');w.className='mdl';let cur='',items=[];
  w.innerHTML=`<div class="mbox" role="dialog" style="max-width:520px;width:100%"><div class="mt">${t('Choose what to back up')}</div><div class="hint" id="pkC" style="word-break:break-all"></div><div class="list" id="pkL" style="max-height:46vh;overflow:auto"></div><div class="mf"><button class="btn pri" id="pkX">${t('Done')}</button></div></div>`;
  const sel=()=>new Set((DRV.s.sources||[]).map(x=>x.path));
  async function show(p){
    const r=await getj('/api/ls?path='+encodeURIComponent(p));cur=r.path;items=r.items;
    const s=sel(),up=cur?`<div class="it"><a class="n" data-o="..">⬆ ..</a></div>`:'';
    $('#pkC').textContent='/'+cur;
    $('#pkL').innerHTML=up+(`<div class="it"><span class="n">${t('This folder')}</span><span class="acts">${s.has(cur)?'✔':ic('up','data-ad="'+esc(cur)+'"','ic',t('Add folder or file'))}</span></div>`)+items.map((e,i)=>{
      const pth=cur?cur+'/'+e.name:e.name;
      return`<div class="it">${e.dir?ic('folder','','fi'):ic('file','','fi')}<${e.dir?'a':'span'} class="n" ${e.dir?`data-o="${i}"`:''}>${esc(e.name)}${e.dir?'/':''}</${e.dir?'a':'span'}><span class="acts">${s.has(pth)?'✔':ic('up','data-ad="'+esc(pth)+'"','ic',t('Add folder or file'))}</span></div>`}).join('');
  }
  w.onclick=async e=>{
    if(e.target===w||e.target.closest('#pkX')){w.remove();loadDrive();return}
    const o=e.target.closest('[data-o]'),a=e.target.closest('[data-ad]');
    if(o){const k=o.dataset.o;await show(k==='..'?cur.split('/').slice(0,-1).join('/'):(cur?cur+'/':'')+items[+k].name)}
    else if(a){const r=await(await post('/api/drive/sources',{path:a.dataset.ad,add:true})).json();DRV.s.sources=r.sources;okT(t('Added ✔'));show(cur)}
  };
  document.body.appendChild(w);show('');
}
$('#drvMain').onclick=async e=>{
  const b=e.target.closest('button,[data-a]');if(!b)return;
  if(b.id=='drvConn')await drvConnect();
  else if(b.id=='drvDisc'){if(await askConfirm(t('Disconnect Google Drive? Files already on Drive stay there.'))){await post('/api/drive/disconnect');loadDrive()}}
  else if(b.id=='drvRun'){await post('/api/drive/run');okT(t('Backup started'));setTimeout(loadDrive,500)}
  else if(b.id=='drvCancel'){await post('/api/drive/cancel')}
  else if(b.id=='drvAdd')drvPicker();
  else if(b.dataset.a=='rm'){await post('/api/drive/sources',{path:b.dataset.p,add:false});loadDrive()}
  else if(b.id=='drvSave'){
    const [hh,mm]=($('#drvTime').value||'00:00').split(':');
    await post('/api/drive/config',{enabled:$('#drvEn').checked,hour:+hh,minute:+mm,keep:+$('#drvKeep').value,max_mb:+$('#drvMax').value,
      mirror_delete:$('#drvDel').checked,folder_name:$('#drvFold').value,excludes:$('#drvEx').value.split('\n')});
    okT(t('Saved ✔'));loadDrive();
  }
};
$('#drvMain').addEventListener('toggle',async e=>{
  if(e.target.id=='drvLogD'&&e.target.open){try{$('#drvLog').textContent=(await getj('/api/drive/log')).log||'—'}catch(x){}}
},true);
setInterval(async()=>{
  if(document.hidden||$('#p-drive').classList.contains('hide')||$('#app').classList.contains('hide'))return;
  try{
    const s=await qj('/api/drive/status'),sig=s.run.running+'|'+(s.last?s.last.ts:0)+'|'+s.connected;
    if(sig!=DRV.sig){
      const a=document.activeElement;
      if(!(a&&$('#drvMain').contains(a)&&/INPUT|TEXTAREA/.test(a.tagName))){DRV.s=s;drvRender(s)}
    }else if(s.run.running)drvProg(s);
  }catch(e){}
},2000);

const applyFileFilter=()=>{applyFilter('#fileQ','#dirList','.it');applyFilter('#fileQ','#fileList','.it')};
let _fq=0;$('#fileQ').addEventListener('input',()=>{clearTimeout(_fq);_fq=setTimeout(()=>{if(($('#fileQ').value||'')&&$('#showAll'))loadDir(cur);else applyFileFilter()},160)});
$('#portQ').addEventListener('input',()=>applyFilter('#portQ','#netListen','tbody tr'));

/* ── tasks: tabs (always-on · cron) ── */
function learnStatusCard(s, section){
  const b=s.bot||{},w=s.web||{},ok=b.status=='online'&&w.status=='online',active=b.service=='active';
  const badge=(v)=>v=='online'?'<span class="tag on">'+t('Online')+'</span>':v=='partial'?'<span class="tag">'+t('Partial')+'</span>':'<span class="tag" style="color:var(--bad)">'+t('Offline')+'</span>';
  const errors=(s.errors||[]).length?'<details style="margin-top:10px"><summary>'+t('Recent errors')+' ('+s.errors.length+')</summary><pre class="log" style="white-space:pre-wrap">'+esc(s.errors.join('\n'))+'</pre></details>':'<small style="color:var(--ok)">'+t('No application errors found in recent logs')+'</small>';
  const controls=section=='#learnTaskStatus'?'<div class="acts" style="margin-top:12px"><button class="btn pri" data-learn-action="start" '+(active?'disabled':'')+'>'+t('Start')+'</button><button class="btn" data-learn-action="stop" '+(!active?'disabled':'')+'>'+t('Stop')+'</button><button class="btn" data-learn-action="restart">'+t('Restart')+'</button></div>':'';
  return '<div class="card" style="margin:10px 0 16px"><div class="row"><b>Learn · Cyber Academy</b><span class="tag">'+(ok?t('All checks passed'):t('Check required'))+'</span><span style="margin-left:auto"></span><button class="btn" data-learn-refresh>'+t('Refresh')+'</button></div>'+
    '<div class="row" style="margin-top:10px"><span class="dot '+(b.status=='online'?'on':'')+'"></span><b>'+t('Telegram bot')+'</b>'+badge(b.status)+'</div>'+
    '<small>@'+esc(b.username||'DefeQovlearnbot')+' · systemd: '+esc(b.service||'unknown')+' · Telegram API: '+(b.telegram&&b.telegram.ok?'OK':esc((b.telegram||{}).error||'unavailable'))+'</small>'+
    '<div class="row" style="margin-top:10px"><span class="dot '+(w.status=='online'?'on':'')+'"></span><b>WebApp</b>'+badge(w.status)+'</div>'+
    '<small><a href="'+esc(w.url||'https://learn.defeqov.duckdns.org')+'" target="_blank">'+esc(w.domain||'learn.defeqov.duckdns.org')+'</a> · local: '+(w.local&&w.local.ok?'HTTP '+w.local.code:'failed')+' · public HTTPS: '+(w.public&&w.public.ok?'HTTP '+w.public.code:'failed')+'</small>'+controls+'<div style="margin-top:10px">'+errors+'</div></div>';
}
async function loadLearnStatus(){
  const ids=['#learnTaskStatus','#learnWebStatus'];
  try{const s=await getj('/api/learn/status');ids.forEach(id=>{const el=$(id);if(el)el.innerHTML=learnStatusCard(s,id)});}
  catch(e){ids.forEach(id=>{const el=$(id);if(el)el.innerHTML='<div class="card"><b>Cyber Academy</b><span style="color:var(--bad)"> '+t('Status check failed')+'</span></div>'})}
}
document.addEventListener('click',e=>{if(e.target.closest('[data-learn-refresh]'))loadLearnStatus()});
document.addEventListener('click',async e=>{
  const btn=e.target.closest('[data-learn-action]');if(!btn)return;
  const action=btn.dataset.learnAction,card=btn.closest('.card');
  card.querySelectorAll('[data-learn-action]').forEach(x=>x.disabled=true);
  try{await post('/api/services/learn/'+action);await loadLearnStatus();}
  catch(err){
    let note=card.querySelector('.learn-action-error');
    if(!note){note=document.createElement('small');note.className='learn-action-error';note.style.color='var(--bad)';card.append(note);}
    note.textContent=String(err&&err.message||'Task action failed');
  }finally{card.querySelectorAll('[data-learn-action]').forEach(x=>x.disabled=false);}
});

async function loadTasks(rest){
  const tab=rest=='cron'?'cron':'bots';curTab.tasks=tab;
  $('#tasksTabs').innerHTML=ttab('tasks',[['bots','Always-on tasks'],['cron','Cron jobs']],tab);
  $('#tasksBots').classList.toggle('hide',tab!='bots');$('#cronMain').classList.toggle('hide',tab!='cron');
  if(tab=='cron')await loadCron();else {await loadBots();await loadLearnStatus()}
}

/* ── account: tabs (info · security · AI & activity) ── */
const ACCTABS=[['info','Account'],['security','Security'],['ai','AI & activity']];
async function loadAccount(rest){
  const tab=ACCTABS.some(x=>x[0]==rest)?rest:'info';curTab.account=tab;
  $('#accTabs').innerHTML=ttab('account',ACCTABS,tab);
  $('#accMain').classList.toggle('hide',tab!='info');$('#accSec').classList.toggle('hide',tab!='security');$('#accAi').classList.toggle('hide',tab!='ai');
  if(tab=='info')await accInfoLoad();else if(tab=='security')await accSecurity();else await accAi();
}

/* — security: 2FA + SSH keys — */
let _qrP=null;
function loadQR(){return _qrP||(_qrP=new Promise((res,rej)=>{const s=document.createElement('script');s.src='https://cdn.jsdelivr.net/npm/qrcode-generator@1.4.4/qrcode.js';s.onload=()=>res(window.qrcode);s.onerror=()=>{_qrP=null;rej()};document.head.appendChild(s)}))}
async function qrSvg(text){try{const q=(await loadQR())(0,'M');q.addData(text);q.make();return q.createSvgTag({cellSize:4,margin:2,scalable:true})}catch(e){return''}}
async function accSecurity(){
  const b=$('#accSec');let tf,ssh;
  try{[tf,ssh]=await Promise.all([getj('/api/2fa'),getj('/api/ssh/keys')])}catch(e){return}
  let h=`<h2 class="h">${t('Two-factor authentication (2FA)')}</h2><div class="card"><div class="row">${dbg(tf.enabled?'on':'')}<b>TOTP</b><span style="color:var(--${tf.enabled?'ok':'mut'})">${t(tf.enabled?'enabled':'disabled')}</span>${tf.enabled?tag(t('{0} recovery codes left',tf.recovery_left)):''}</div>
    <small>${t('Use an authenticator app (Google Authenticator, Aegis, Authy…). Login will ask for a 6-digit code.')}</small>
    <div class="acts"><button class="btn ${tf.enabled?'bad':'pri'}" id="tfBtn">${t(tf.enabled?'Disable 2FA':'Enable 2FA')}</button></div><div id="tfSetup" class="hide"></div></div>`;
  h+=`<h2 class="h">${t('SSH keys')}</h2><p class="hint">${t('Public keys allowed to log in as this user')}: <code>${esc(ssh.file)}</code></p><div class="list">`
    +(ssh.items.length?ssh.items.map(k=>`<div class="it" data-fp="${esc(k.fp)}"><span class="n">${esc(k.comment||'—')} <span class="tag">${esc(k.type)}</span></span><span class="acts">${ic('trash','data-a="del"','ic',t('Delete'))}</span><span class="meta">${esc(k.fp)}</span></div>`).join(''):`<span style="color:var(--mut)">${t('(none)')}</span>`)
    +`</div><textarea class="tin" id="sshNew" rows="3" placeholder="ssh-ed25519 AAAA… comment" spellcheck="false" autocapitalize="off"></textarea><div class="bar2"><button class="btn pri" id="sshAdd">${t('Add key')}</button></div>`;
  setH(b,h);
  b.onclick=async e=>{
    try{
      if(e.target.closest('#tfBtn')){
        if(tf.enabled){
          const r=await askForm(t('Disable 2FA'),[{k:'password',label:t('Current password'),type:'password'},{k:'code',label:t('6-digit code or recovery code'),ph:'123456'}],t('Disable'));
          if(!r)return;await post('/api/2fa/disable',r);okT();b.__h=null;return accSecurity();
        }
        const s=await(await post('/api/2fa/setup')).json(),svg=await qrSvg(s.uri),box=$('#tfSetup');
        box.classList.remove('hide');
        box.innerHTML=`<div class="tfs"><div class="qr">${svg}</div><div style="flex:1;min-width:220px"><p>${t('1. Scan the QR code with your authenticator app, or type this secret:')}</p><code class="sec">${esc(s.secret)}</code>
          <p>${t('2. Enter the 6-digit code to confirm:')}</p><div class="ig"><input id="tfCode" inputmode="numeric" maxlength="6" placeholder="123456" autocomplete="one-time-code"><button id="tfOk">${t('Confirm')}</button></div></div></div>`;
        $('#tfCode').focus();return;
      }
      if(e.target.closest('#tfOk')){
        const r=await(await post('/api/2fa/enable',{code:$('#tfCode').value.trim()})).json();
        await modal({title:t('Recovery codes'),html:`<p>${t('Save these one-time codes somewhere safe. Each works once if you lose your phone.')}</p><pre class="log">${esc(r.recovery.join('\n'))}</pre><button class="btn" data-copy="${esc(r.recovery.join('\n'))}">${t('Copy')}</button>`,ok:t('I saved them'),cancel:t('Close')});
        okT(t('2FA enabled ✔'));b.__h=null;return accSecurity();
      }
      if(e.target.closest('#sshAdd')){
        const k=$('#sshNew').value.trim();if(!k){toast(t('Paste a public key first'),'bad');return}
        await post('/api/ssh/keys',{key:k});okT(t('Key added ✔'));b.__h=null;return accSecurity();
      }
      const d=e.target.closest('[data-a="del"]');
      if(d){const fp=d.closest('[data-fp]').dataset.fp;
        if(!await askConfirm(t('Remove this SSH key? Make sure you still have another way to log in.')))return;
        await post('/api/ssh/keys/delete',{fp});okT();b.__h=null;accSecurity()}
    }catch(err){}
  };
}

/* — AI & activity: API tokens · audit log · console recordings — */
const aiPrompt=(tok,base)=>`You are my DevOps assistant for my VPS. You control it through the REST API of my control panel "Alita Systems · DefeQov Panel".

BASE URL: ${base}
AUTH: send the header  Authorization: Bearer ${tok||'<YOUR_TOKEN>'}  with every request. JSON in, JSON out.
Reply to me in ${LANG=='tg'?'Tajik (Cyrillic)':LANG=='ru'?'Russian':'English'}.

READ (GET): /api/stats  /api/procs?sort=cpu|mem&q=  /api/services  /api/docker  /api/cron  /api/ufw  /api/net  /api/bots  /api/webs  /api/consoles
            /api/ls?path=<dir relative to home>  /api/read?path=<file>  /api/bots/<name>/log  /api/webs/<name>/log  /api/services/<name>/log  /api/audit
WRITE (POST, needs a "full" token): /api/exec {"cmd":"…","cwd":"<dir>","timeout":30} → {rc,out,err}   /api/write {"path","content"}   /api/mkdir  /api/rename  /api/delete
            /api/bots/<name>/start|stop|restart   /api/webs/<name>/do/reload   /api/webs/<name>/git/pull   /api/services/<name>/start|stop|restart
RULES:
1. Inspect first (read-only calls), explain what you found, then act with the smallest possible change.
2. Ask me before anything destructive (delete, kill, firewall changes, restart of production services, overwriting files). Make a backup copy before editing a file.
3. Every call you make is recorded in my panel's activity log — never try to hide or alter it.
4. Never print secrets (tokens, passwords, .env contents) in your answers.
5. After every change, verify it worked (status, logs) and summarise what you did.`;
async function accAi(){
  const b=$('#accAi');let toks,rec;
  try{[toks,rec]=await Promise.all([getj('/api/ai/tokens'),getj('/api/rec')])}catch(e){return}
  const base=location.origin;
  let h=`<h2 class="h">${t('Connect ChatGPT / AI agents')}</h2>
    <p class="hint">${t('Create an API token, give it to ChatGPT (or any agent) together with the prompt below. A "read" token can only view; a "full" token can also run commands. Every action is recorded in the activity log.')}</p><div class="list" id="tkList">`
    +(toks.length?toks.map(x=>`<div class="it" data-id="${esc(x.id)}"><span class="n">${esc(x.name)} ${tag(x.scope,x.scope=='full'?'':'on')}</span><span class="acts">${ic('trash','data-a="deltok"','ic',t('Delete'))}</span><span class="meta">${t('Last used')}: ${x.last_used?ago(x.last_used)+' · '+esc(x.ip):'—'}</span></div>`).join(''):`<span style="color:var(--mut)">${t('(none)')}</span>`)+`</div>
    <div class="row fl"><input class="tin" id="tkName" placeholder="${esc(t('Token name, e.g. chatgpt'))}" style="flex:1;min-width:140px" autocapitalize="off"><select class="tin" id="tkScope" style="width:auto"><option value="read">${t('Read only')}</option><option value="full">${t('Full access')}</option></select><button class="btn pri" id="tkAdd">${t('Create token')}</button></div>
    <details class="wf" style="margin-top:12px"><summary>${t('Prompt for ChatGPT')}</summary><pre class="log" id="aiPrompt" style="margin-top:8px"></pre><div class="bar2"><button class="btn" id="aiCopy">${t('Copy prompt')}</button></div></details>`;
  h+=`<h2 class="h">${t('Activity log')}</h2><p class="hint">${t('Everything done through the panel or the API: who, what, when.')}</p>
    <div class="filt"><input class="tin" id="auQ" placeholder="${esc(t('Search activity…'))}" autocapitalize="off"><select class="tin" id="auA" style="flex:0 0 auto;width:auto"><option value="">${t('Everyone')}</option><option value="ai:">AI</option><option value="panel">${t('Panel')}</option><option value="webhook">Webhook</option><option value="anon">${t('Anonymous')}</option></select><button class="btn" id="auR">${t('Refresh')}</button><button class="btn bad" id="auClr">${t('Clear')}</button></div>
    <div class="tbw"><table class="tb"><thead><tr><th>${t('Time')}</th><th>${t('Who')}</th><th>${t('Action')}</th><th>${t('Details')}</th><th></th><th>IP</th></tr></thead><tbody id="auTb"></tbody></table></div>`;
  h+=`<h2 class="h">${t('Console recordings')}</h2><p class="hint">${t('Turn on "● Record" in a console to save every command and its output.')}</p><div class="list" id="recList">`
    +(rec.length?rec.map(x=>`<div class="it" data-id="${esc(x.id)}"><span class="n">${esc(x.id.slice(0,8))} ${x.live?tag('● live','on'):''}</span><span class="acts"><button class="btn" data-a="cmds">${t('Commands')}</button><button class="btn" data-a="out">${t('Output')}</button><a class="btn" href="/api/rec/${encodeURIComponent(x.id)}/download?kind=out">${t('Download')}</a><button class="btn bad" data-a="recdel">${t('Delete')}</button></span><span class="meta">${fdate(x.mtime)} · ${x.cmds} ${t('commands')} · ${fmt(x.out_size)}</span></div>`).join(''):`<span style="color:var(--mut)">${t('(none)')}</span>`)+'</div>';
  setH(b,h);
  $('#aiPrompt').textContent=aiPrompt('',base);
  $('#auQ').oninput=()=>{clearTimeout(b._t);b._t=setTimeout(loadAudit,250)};$('#auA').onchange=loadAudit;$('#auR').onclick=loadAudit;
  b.onclick=async e=>{
    try{
      if(e.target.closest('#aiCopy'))return copyText($('#aiPrompt').textContent);
      if(e.target.closest('#tkAdd')){
        const r=await(await post('/api/ai/tokens',{name:$('#tkName').value.trim(),scope:$('#tkScope').value})).json();
        await modal({title:t('Your new token'),html:`<p>${t('Copy it now — it will not be shown again.')}</p><code class="sec">${esc(r.token)}</code><button class="btn" data-copy="${esc(r.token)}">${t('Copy token')}</button> <button class="btn" data-copy="${esc(aiPrompt(r.token,base))}">${t('Copy prompt with token')}</button>`,ok:t('Done'),cancel:t('Close')});
        b.__h=null;return accAi();
      }
      if(e.target.closest('#auClr')){if(!await askConfirm(t('Clear the whole activity log?')))return;await post('/api/audit/clear');okT();return loadAudit()}
      const el=e.target.closest('[data-a]');if(!el)return;const row=el.closest('[data-id]'),a=el.dataset.a;
      if(a=='deltok'){if(!await askConfirm(t('Revoke this token? Anything using it will stop working.')))return;await post('/api/ai/tokens/delete',{id:row.dataset.id});okT();b.__h=null;return accAi()}
      if(a=='cmds'){const r=await getj('/api/rec/'+encodeURIComponent(row.dataset.id)+'?kind=cmds');
        return modal({title:t('Commands'),html:`<pre class="log">${esc(r.items.map(x=>fdate(x.t)+'  $ '+x.cmd).join('\n')||t('(empty)'))}</pre>`,ok:t('Close'),cancel:t('Close')})}
      if(a=='out'){const r=await getj('/api/rec/'+encodeURIComponent(row.dataset.id)+'?kind=out');
        return modal({title:t('Output'),html:`<pre class="log">${esc(r.text||t('(empty)'))}</pre>`,ok:t('Close'),cancel:t('Close')})}
      if(a=='recdel'){if(!await askConfirm(t('Delete this recording?')))return;await post('/api/rec/delete',{id:row.dataset.id});okT();b.__h=null;accAi()}
    }catch(err){}
  };
  loadAudit();
}
async function loadAudit(){
  if(!$('#auTb')||!activeP('account','ai'))return;
  try{
    const r=await qj('/api/audit?limit=200&q='+encodeURIComponent($('#auQ').value.trim())+'&actor='+encodeURIComponent($('#auA').value));
    setH($('#auTb'),r.items.length?r.items.map(x=>`<tr><td>${fdate(x.t)}</td><td>${esc(x.actor)}</td><td>${esc(x.action)}</td><td class="cmd" title="${esc(x.detail)}">${esc(x.detail)}</td><td>${x.ok?'<span style="color:var(--ok)">✔</span>':'<span style="color:var(--bad)">✕</span>'}</td><td>${esc(x.ip||'')}</td></tr>`).join(''):`<tr><td colspan="6" style="color:var(--mut)">${t('(none)')}</td></tr>`);
  }catch(e){}
}
setInterval(()=>{if(!document.hidden&&activeP('account','ai'))loadAudit()},5000);

/* — console recording button — */
function recLabel(){
  const c=con&&CONS.find(x=>x.id==con.id),on=!!(c&&c.rec),b=$('#conRec');if(!b)return;
  b.classList.toggle('bad',on);setT($('#conRecT'),t(on?'■ Stop recording':'● Record'));
}
$('#conRec').onclick=async()=>{
  if(!con)return;const c=CONS.find(x=>x.id==con.id),on=!(c&&c.rec);
  try{await post('/api/consoles/'+encodeURIComponent(con.id)+'/'+(on?'rec_on':'rec_off'));await loadConsoles();okT(t(on?'Recording started':'Recording stopped'))}catch(e){}
};

/* — web apps: Git deploy · webhook · custom Caddy — */
function gitBlock(w){
  if(!w.git)return'';
  const url=w.hook?location.origin+'/api/webhook/'+encodeURIComponent(w.name)+'/'+w.hook:'';
  return `<h2 class="h">Git</h2><p class="hint">${t('The source folder is a Git repository. Pull updates, install requirements.txt if it changed, and reload.')}</p>
    <div class="bar2"><button class="btn grn" data-w="gitpull">⇣ ${t('Git pull & reload')}</button><button class="btn ${w.hook?'bad':''}" data-w="${w.hook?'hookoff':'hookon'}">${t(w.hook?'Disable webhook':'Enable webhook')}</button></div>`
    +(url?`<label class="ml" style="display:block;color:var(--mut);font-size:.85rem;margin:8px 0 4px">${t('Webhook URL (GitHub / GitLab push event, method POST)')}</label><div class="ig"><input readonly value="${esc(url)}" onclick="this.select()"><button data-copy="${esc(url)}">${t('Copy')}</button></div><p class="hint">${t('Keep this URL secret — anyone who knows it can trigger a deploy.')}</p>`:'');
}

/* ═════════ web apps ═════════ */
const KINDS={wsgi:'Python WSGI (Flask, Django)',asgi:'Python ASGI (FastAPI)',proxy:'Manual: existing local port',custom:'Custom command',static:'Static files only'};
const SHOW={proxy:['port'],static:['src'],wsgi:['src','module','venv','port','env'],asgi:['src','module','venv','port','env'],custom:['src','cmd','port','env']};
let webCur=null,webMsg='',webMsgCls='okm',WEBST={},buildT=null;
const baseDomain=()=>WEBST.base||'';
function wfield(f,label,ph,val,tog){return `<div class="wf" ${tog?`data-for="${f}"`:''}><label>${label}</label><input class="tin" data-f="${f}" placeholder="${esc(ph)}" value="${esc(val==null?'':val)}" autocapitalize="off" autocorrect="off" spellcheck="false"></div>`}
function wtext(f,label,ph,val,tog){return `<div class="wf" ${tog?`data-for="${f}"`:''}><label>${label}</label><textarea class="tin" data-f="${f}" placeholder="${esc(ph)}" autocapitalize="off" autocorrect="off" spellcheck="false">${esc(val==null?'':val)}</textarea></div>`}
const envText=o=>Object.entries(o||{}).map(([k,v])=>k+'='+v).join('\n');
function wfields(w,isNew){
  let h='';
  if(isNew){
    h+=wfield('name',t('Name'),t('e.g. {0}','cinema'),'');
    h+=`<div class="wf"><label>${t('Your web app address')}</label><div id="wurl" class="tin" style="background:var(--soft);word-break:break-all">—</div></div>`;
    h+=`<div class="wf"><label>${t('Framework')}</label><select class="tin" data-f="kind" id="wkind">${Object.entries(KINDS).map(([v,l])=>`<option value="${v}">${esc(t(l))}</option>`).join('')}</select></div>`;
  }else h+=wfield('domain',t('Domain'),'',w.domain);
  h+=wfield('src',t('Source code directory (relative to home)'),t('e.g. {0}','defeqov'),w.src,1)
    +wfield('module',t('WSGI / ASGI module'),'app:app',w.module,1)
    +`<div class="wf" data-for="module" style="margin-top:-2px"><small style="color:var(--mut)">${t('Flask: app:app · Django: myproject.wsgi:application · FastAPI: main:app')}</small></div>`
    +wfield('venv',t('Virtualenv (optional, relative to home)'),t('e.g. {0}','defeqov/venv'),w.venv,1)
    +wfield('cmd',t('Command ({port} = assigned port)'),t('e.g. {0}','python3 server.py'),w.cmd,1)
    +wfield('port',t('Port (empty = automatic)'),t('e.g. {0}','8080'),w.port||'',1);
  if(isNew)h+=`<details class="wf"><summary>${t('Advanced options')}</summary>${wfield('domain',t('Custom domain (optional)'),'app.example.com','')}${wtext('env',t('Environment variables (KEY=value, one per line)'),'TOKEN=123456:ABC\nDEBUG=0','',1)}</details>`;
  else h+=wtext('env',t('Environment variables (KEY=value, one per line)'),'TOKEN=123456:ABC\nDEBUG=0',envText(w.env),1)+wtext('extra_caddy',t('Custom Caddy directives (advanced, optional)'),'header X-Frame-Options DENY\nencode gzip',w.extra_caddy||'')+`<div class="wf"><small style="color:var(--mut)">${t('Added inside this site block of the Caddyfile. Invalid directives are rejected.')}</small></div>`;
  return `<div id="wfields">${h}</div>`;
}
function applyKind(k){$$('#wfields .wf[data-for]').forEach(d=>d.classList.toggle('hide',!SHOW[k].includes(d.dataset.for)))}
function updUrl(){
  const el=$('#wurl');if(!el)return;
  const g=f=>($('#webBody [data-f="'+f+'"]')||{value:''}).value.trim().toLowerCase();
  const dom=g('domain'),n=g('name').replace(/_/g,'-'),b=baseDomain();
  el.textContent=dom?'https://'+dom:(b?'https://'+(n||'…')+'.'+b:t('Enter a custom domain in Advanced options'));
}
function wbody(){const f={};$$('#webBody [data-f]').forEach(i=>f[i.dataset.f]=i.value.trim());f.port=parseInt(f.port)||0;return f}
function setupBanner(st){
  return `<div class="warn"><b>${t('One-time setup needed')}</b><br>${t('Connect Caddy to the panel: run this single command as root over SSH, then reload this page:')}
  <pre class="log" style="margin:8px 0">${esc(st.setup_cmd||'')}</pre><button class="btn" data-w="copysetup" data-c="${esc(st.setup_cmd||'')}">${t('Copy')}</button></div>`;
}
function webNew(){return `<h2 class="h">${t('Add a new web app')}</h2>${wfields({},true)}<button class="btn pri" data-w="create" style="margin-top:12px">${t('Create')}</button>
  <p class="hint">${t('The address is created automatically from the name. HTTPS is issued automatically. A custom domain must point to this server (DNS A record).')}</p>`}
function dnsBadge(w){
  const d=w.dns||'';if(!d||d=='unknown')return '';
  if(d=='ok')return `<span class="tag on">${t('DNS ✔')}</span>`;
  if(d=='none')return `<span class="tag" style="color:var(--bad)">${t('DNS: not found yet')}</span>`;
  return `<span class="tag" style="color:var(--bad)">${t('DNS: points elsewhere ({0})',esc(d.split(':')[1]||''))}</span>`;
}
function webView(w){
  const k=w.kind,isProc=['wsgi','asgi','custom'].includes(k),bad=w.dns&&w.dns!='ok'&&w.dns!='unknown';
  let h=`<h2 class="h" style="border:0;margin-bottom:0">${t('Configuration for')} <a href="https://${esc(w.domain)}" target="_blank">${esc(w.domain)}</a></h2>
  <p style="color:var(--mut);margin-top:4px">${esc(t(KINDS[k]))} · ${w.building?`<span style="color:var(--blue)">${t('building…')}</span>`:w.enabled?(w.running?`<span style="color:var(--ok)">${t('running')}</span>`:`<span style="color:var(--bad)">${t('not responding')}</span>`):t('disabled')} ${dnsBadge(w)}</p>`;
  if(webMsg){h+=`<div class="warn ${webMsgCls}">${esc(webMsg)}</div>`;webMsg='';webMsgCls='okm'}
  if(bad)h+=`<div class="warn">${t('Point the DNS A record of {0} to {1}, then press Reload.',esc(w.domain),esc(WEBST.public_ip||'—'))}</div>`;
  h+=`<div class="bar2"><button class="btn grn" data-w="reload">⟳ ${t('Reload {0}',esc(w.domain))}</button><a class="btn" href="https://${esc(w.domain)}" target="_blank">${t('Open site')}</a>
    <button class="btn yel2" data-w="${w.enabled?'disable':'enable'}">${t(w.enabled?'Disable webapp':'Enable webapp')}</button><button class="btn bad" data-w="delete">${t('Delete')}</button></div>`;
  h+=`<h2 class="h">${t('Code')}</h2>${wfields(w,false)}<button class="btn pri" data-w="save" style="margin-top:10px">${t('Save')}</button>`;
  h+=gitBlock(w);
  if(k=='wsgi'||k=='asgi')h+=`<h2 class="h">${t('Virtualenv & packages')}</h2><p class="hint">${t('Creates the virtualenv, installs requirements.txt and gunicorn/uvicorn, then restarts the app.')}</p>
    <button class="btn" data-w="build" ${w.building?'disabled':''}>${t('Create virtualenv & install requirements')}</button>`;
  h+=`<h2 class="h">${t('Static files')}</h2><div class="list">`+(w.statics.length?w.statics.map(x=>`<div class="it"><span class="n">${esc(x.url)} → ${esc(x.dir)}</span><span class="acts">${ic('trash',`data-w="sdel" data-u="${esc(x.url)}"`)}</span></div>`).join(''):`<span style="color:var(--mut)">${t('(none)')}</span>`)+`</div>
  <div class="ig"><input id="su" placeholder="${esc(t('URL, eg /static'))}"><input id="sd" placeholder="${esc(t('Directory, eg defeqov/static'))}" style="border-radius:0"><button data-w="sadd">${t('Add')}</button></div>`;
  h+=`<h2 class="h">${t('Security')}</h2><p>${t("HTTPS certificate: automatic (Let's Encrypt via Caddy).")}</p>
  <p>${t('Password protection')}: <b>${w.auth?t('enabled ({0})',esc(w.auth.user)):t('disabled')}</b></p>
  <div style="display:grid;gap:8px;max-width:420px"><input class="tin" id="au" placeholder="${esc(t('Username'))}" value="${w.auth?esc(w.auth.user):''}" autocapitalize="off">
  <input class="tin" id="ap" type="password" placeholder="${esc(t('Password (min 6 characters)'))}"></div>
  <div class="bar2"><button class="btn" data-w="aset">${w.auth?t('Update'):t('Enable')}</button>${w.auth?`<button class="btn bad" data-w="aoff">${t('Remove')}</button>`:''}</div>`;
  if(isProc)h+=`<h2 class="h">${t('Log files')}</h2><button class="btn" data-w="log">↻ ${t('Refresh')}</button><pre class="log" id="wlog" style="margin-top:10px"></pre>`;
  return h;
}
async function loadWebLog(){
  if(!webCur||!$('#wlog'))return;
  try{const r=await getj('/api/webs/'+encodeURIComponent(webCur)+'/log?lines=200'),p=$('#wlog');p.textContent=r.log||t('(empty)');p.scrollTop=p.scrollHeight}catch(e){}
}
function watchBuild(name){
  clearTimeout(buildT);
  buildT=setTimeout(async()=>{
    if(webCur!=name||$('#p-web').classList.contains('hide'))return;
    try{
      const w=(await getj('/api/webs')).find(x=>x.name==name);
      loadWebLog();
      if(w&&w.building)watchBuild(name);
      else{webMsg=t('Build finished — check the log below');loadWeb(name)}
    }catch(e){}
  },3000);
}
async function loadWeb(sel){
  const [ws,st]=await Promise.all([getj('/api/webs?dns=1'),getj('/api/webs/status')]);
  WEBST=st;
  if(!sel&&ws.length){go('web',ws[0].name);return}
  webCur=sel&&sel!='new'?sel:null;
  let h=st.ok?'':setupBanner(st);
  h+='<div id="learnWebStatus" data-dyn></div>';
  h+='<div class="wtabs">'+ws.map(w=>`<a class="wtab ${w.name==sel?'on':''}" href="#/web/${encodeURIComponent(w.name)}">${esc(w.domain)}</a>`).join('')+'</div>';
  h+=`<a href="#/web/new" style="display:inline-block;margin:12px 0">＋ ${t('Add a new web app')}</a>`;
  if(sel=='new')h+=webNew();
  else if(sel){const w=ws.find(x=>x.name==sel);h+=w?webView(w):`<p>${t('Web app not found.')}</p>`}
  else h+=`<p style="color:var(--mut)">${t('No web apps yet.')}</p>`;
  $('#webBody').innerHTML=h;
  loadLearnStatus();
  if(sel=='new'){applyKind($('#wkind').value);$('#wkind').onchange=()=>applyKind($('#wkind').value);updUrl()}
  else if(sel){const w=ws.find(x=>x.name==sel);if(w){applyKind(w.kind);loadWebLog();if(w.building)watchBuild(sel)}}
}
$('#webBody').addEventListener('input',e=>{if(e.target.closest('[data-f]'))updUrl()});
$('#webBody').onclick=async e=>{
  const el=e.target.closest('[data-w]');if(!el)return;
  const a=el.dataset.w,U='/api/webs/'+encodeURIComponent(webCur||'');
  try{
    if(a=='copysetup'){await navigator.clipboard.writeText(el.dataset.c);el.textContent=t('Copied ✔');return}
    if(a=='log')return loadWebLog();
    if(a=='create'){const b=wbody();await post('/api/webs',b);webMsg=t('Created ✔');go('web',b.name);return}
    if(a=='save'){await post(U+'/save',wbody());webMsg=t('Saved and reloaded ✔')}
    else if(a=='reload'){await post(U+'/do/reload');webMsg=t('Reloaded ✔')}
    else if(a=='build'){await post(U+'/build');webMsg=t('Build started — watch the log')}
    else if(a=='gitpull'){const r=await(await post(U+'/git/pull')).json();webMsg=t('Git pull done ✔')+(r.built?' — '+t('Build started — watch the log'):'')}
    else if(a=='hookon'||a=='hookoff'){await post(U+'/hook',{on:a=='hookon'});webMsg=t(a=='hookon'?'Webhook enabled ✔':'Webhook disabled')}
    else if(a=='sadd'){await post(U+'/static',{url:$('#su').value.trim(),dir:$('#sd').value.trim()});webMsg=t('Static mapping added ✔')}
    else if(a=='sdel'){await post(U+'/static_del',{url:el.dataset.u,dir:''})}
    else if(a=='aset'){await post(U+'/auth',{user:$('#au').value.trim(),password:$('#ap').value});webMsg=t('Password protection enabled ✔')}
    else if(a=='aoff'){await post(U+'/do/auth_off');webMsg=t('Password protection removed')}
    else if(a=='disable'||a=='enable'){await post(U+'/do/'+a);webMsg=t(a=='disable'?'Disabled':'Enabled ✔')}
    else if(a=='delete'){if(!await askConfirm(t('Delete this web app? (code stays)')))return;await post(U+'/do/delete');go('web','');return}
    loadWeb(webCur);
  }catch(err){}
};

/* ═════════ tasks ═════════ */
let curLog=null,lastBots=[];
async function loadBots(){
  const bs=await getj('/api/bots');lastBots=bs;
  $('#taskList').innerHTML=bs.length?bs.map(b=>`<div class="card"><div class="row"><span class="dot ${b.running?'on':''}"></span><b>${esc(b.name)}</b> <span style="color:var(--mut)">${t(b.running?'running':'stopped')}</span><span class="tag ${b.auto?'on':''}">${t(b.auto?'always-on':'manual')}</span></div>
    <small>${esc(b.cwd)}</small><small>$ ${esc(b.cmd)}</small>
    <div class="acts" data-n="${esc(b.name)}"><button class="btn" data-a="start">${t('Start')}</button><button class="btn" data-a="stop">${t('Stop')}</button><button class="btn" data-a="restart">${t('Restart')}</button><button class="btn" data-a="log">${t('Log')}</button><button class="btn" data-a="${b.auto?'auto_off':'auto_on'}">${t(b.auto?'Auto-restart: ON':'Auto-restart: OFF')}</button><button class="btn" data-a="edit">${t('Edit')}</button><button class="btn bad" data-a="delete">${t('Delete')}</button></div></div>`).join(''):`<p style="color:var(--mut)">${t('No additional tasks yet.')}</p>`;
  if(curLog)showLog();
}
$('#taskList').onclick=async e=>{
  const b=e.target.closest('button');if(!b)return;
  const a=b.dataset.a,n=b.parentElement.dataset.n,N='/api/bots/'+encodeURIComponent(n)+'/';
  if(a=='log'){curLog=n;return showLog()}
  if(a=='delete'&&!await askConfirm(t('Remove task {0}? (files stay)',n)))return;
  if(a=='edit'){
    const x=lastBots.find(v=>v.name==n);if(!x)return;
    const rel=x.cwd.startsWith(ROOTP+'/')?x.cwd.slice(ROOTP.length+1):x.cwd;
    const f=await askPrompt(t('Folder:'),rel);if(f===null)return;
    const c=await askPrompt(t('Command:'),x.cmd);if(c===null)return;
    try{await post('/api/bots_edit/'+encodeURIComponent(n),{name:n,cwd:f,cmd:c});if(x.running)await post(N+'restart')}finally{loadBots()}
    return;
  }
  try{await post(N+a)}finally{loadBots()}
};
async function showLog(){
  if(!curLog)return;
  $('#logBox').classList.remove('hide');$('#logTitle').textContent=t('Log: {0}',curLog);
  try{
    const r=await getj(`/api/bots/${encodeURIComponent(curLog)}/log?lines=300`),p=$('#logPre');
    const bottom=p.scrollHeight-p.scrollTop-p.clientHeight<40;
    p.textContent=r.log||t('(empty)');if(bottom)p.scrollTop=p.scrollHeight;
  }catch(e){}
}
$('#logRef').onclick=showLog;
$('#tAdd').onclick=async()=>{
  await post('/api/bots',{name:$('#tn').value.trim(),cwd:$('#tc').value.trim(),cmd:$('#tm').value.trim()});
  ['#tn','#tc','#tm'].forEach(s=>$(s).value='');loadBots();
};

/* ═════════ network ═════════ */
const tbl=(head,rows)=>`<table class="tb"><thead><tr>${head.map(x=>`<th>${x}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table>`;
async function loadNet(refresh){
  const n=await getj('/api/net'+(refresh===true?'?refresh=1':''));
  const tile=(l,v,sub)=>`<div class="tile"><small>${l}</small><div class="v s">${v}</div><small>${sub||''}</small></div>`;
  $('#netTiles').innerHTML=tile(t('Server IP'),esc(n.ip||'—'))+
    tile(t('Base domain'),esc(n.base||'—'),n.base_domain?'':t('Automatic domain'))+
    tile(t('Panel address'),n.panel_url?`<a href="${esc(n.panel_url)}" target="_blank">${esc(n.panel_url.replace('https://',''))}</a>`:'—')+
    tile(t('Caddy (HTTPS)'),`<span style="color:var(--${n.caddy.ok?'ok':'bad'})">${t(n.caddy.ok?'connected':'not connected')}</span>`);
  try{const iv=await qj('/api/internet');$('#netTiles').insertAdjacentHTML('beforeend',tile(t('Internet'),`<span style="color:var(--${iv.online?'ok':'bad'})">${t(iv.online?'Online':'Offline')}</span>`,iv.online?iv.ping+' ms':''))}catch(e){}
  $('#baseIn').value=n.base_domain||'';$('#baseIn').placeholder=n.auto_base||'example.com';
  $('#netApps').innerHTML=n.apps.length?tbl([t('Name'),t('Domain'),t('Type'),t('Port'),t('Status')],n.apps.map(a=>`<tr><td><a href="#/web/${encodeURIComponent(a.name)}">${esc(a.name)}</a></td><td>${esc(a.domain)}</td><td>${esc(a.kind)}</td><td>${a.port||'—'}</td><td>${!a.enabled?t('disabled'):a.listening===null?'—':t(a.listening?'listening':'not listening')}</td></tr>`)):`<p style="color:var(--mut)">${t('No web apps yet.')}</p>`;
  $('#netListen').innerHTML=n.listen.length?tbl([t('Address'),t('Port'),t('Process'),t('App')],n.listen.map(l=>`<tr><td>${esc(l.addr)}</td><td>${l.port}</td><td>${esc(l.proc||'—')}</td><td>${esc(l.app||'')}</td></tr>`)):`<p style="color:var(--mut)">${t('(none)')}</p>`;
  applyFilter('#portQ','#netListen','tbody tr');loadFw();
}
$('#ipRe').onclick=()=>loadNet(true).catch(()=>{});
async function saveBase(v){try{await post('/api/webs_settings',{base_domain:v});await loadNet();alert(t('Saved ✔'))}catch(e){}}
$('#baseSave').onclick=()=>saveBase($('#baseIn').value.trim());
$('#baseAuto').onclick=()=>saveBase('');

/* ═════════ account / help ═════════ */
async function accInfoLoad(){
  ME=await getj('/api/me');
  const tile=(l,v)=>`<div class="tile"><small>${l}</small><div class="v s">${esc(v||'—')}</div></div>`;
  $('#accInfo').innerHTML=tile(t('User'),ME.user)+tile(t('Home directory'),ME.root)+tile(t('Hostname'),ME.host)+tile(t('Server IP'),ME.public_ip)+tile(t('Panel version'),ME.version)+tile('Python',ME.python);
}
$('#pwSave').onclick=async()=>{
  const o=$('#pwOld').value,n=$('#pwNew').value,n2=$('#pwNew2').value,m=$('#pwMsg');
  m.className='hide';
  if(n!=n2){m.className='warn badm';m.textContent=t('Passwords do not match');return}
  try{await post('/api/password',{old:o,new:n});['#pwOld','#pwNew','#pwNew2'].forEach(s=>$(s).value='');m.className='warn okm';m.textContent=t('Password changed ✔')}catch(e){}
};
function renderHelp(){$('#helpBody').innerHTML=[1,2,3,4,5,6,7,8].map(i=>`<li>${esc(t('help.'+i))}</li>`).join('')}

setInterval(()=>{
  if($('#app').classList.contains('hide')||document.hidden)return;
  if(!$('#p-dash').classList.contains('hide')&&Date.now()-lastFull>10000)loadDash().catch(()=>{});
  if(activeP('tasks','bots'))loadBots().catch(()=>{});
  if(!$('#p-consoles').classList.contains('hide'))loadConsoles().catch(()=>{});
},5000);
setInterval(()=>{
  if(document.hidden)return;
  if(activeP('tasks','bots')||!$('#p-web').classList.contains('hide'))loadLearnStatus().catch(()=>{});
},30000);
setInterval(()=>{
  const dash=!$('#p-dash').classList.contains('hide');
  if(dash||Date.now()-lastStat>10000)tickStats().catch(()=>{});
},2500);
document.addEventListener('visibilitychange',()=>{if(!document.hidden)tickStats().catch(()=>{})});

document.documentElement.lang=LANG;renderLang();tx(document.body);
buildSpeedo();fetch('/api/me').then(r=>r.ok?showApp():showLogin());
</script></body></html>
"""

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "setup":
        setup()
        sys.exit()
    if len(sys.argv) > 1 and sys.argv[1] == "caddy-setup":
        caddy_setup()
        sys.exit()
    if len(sys.argv) > 1 and sys.argv[1] == "export-ui":
        p = Path(__file__).resolve().with_name("panel.html")
        p.write_text(HTML, encoding="utf-8")
        print("Written:", p, "- edit it; the panel reloads it automatically (no restart needed).")
        sys.exit()
    if len(sys.argv) > 1 and sys.argv[1] == "install":
        install()
        sys.exit()
    if not CONF_FILE.exists():
        sys.exit("Run first: python panel.py setup   (or full auto-install on a VPS: python3 panel.py install)")
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    try:
        import websockets  # noqa: F401
    except ImportError:
        try:
            import wsproto  # noqa: F401
        except ImportError:
            sys.exit("The terminal needs WebSocket support: pip install websockets")
    threading.Thread(target=supervisor, daemon=True).start()
    threading.Thread(target=public_ip, daemon=True).start()
    threading.Thread(target=logrotator, daemon=True).start()
    threading.Thread(target=drive_scheduler, daemon=True).start()
    import uvicorn
    uvicorn.run(build_app(), host=os.environ.get("PANEL_HOST", "127.0.0.1"),
                port=int(os.environ.get("PANEL_PORT", "8080")), log_level="warning")
