"""mon-privacy-signing: privacy policy page, code signing policy, no IP hash per probe (open items #14, #19)."""
import os
import re
import time

from csrmon import store as store_mod
from csrmon.api import Api

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
WEB = os.path.join(ROOT, "csrmon", "web")


def read(*p):
    with open(os.path.join(ROOT, *p), encoding="utf-8") as f:
        return f.read()


def test_privacy_page_served():
    for path in ("/privacypolicy", "/privacypolicy/"):
        status, hdrs, body = Api._static(path)
        assert status == 200 and hdrs["Content-Type"].startswith("text/html")
        assert body == open(os.path.join(WEB, "privacy.html"), "rb").read()
    assert Api._static("/privacy.html") is None


def test_privacy_page_content():
    t = read("csrmon", "web", "privacy.html")
    assert "Privacy policy" in t and 'id="what-the-monitor-stores"' in t
    assert "mailto:" in t and "GDPR" in t
    assert "IP address is not stored" in t and "90 days" in t and "30 days" in t
    assert "cannot be deleted" in t  # on-chain summaries
    assert re.search(r'href="static/style\.css"', t)  # relative, works under /mainnet/ and /testnet/
    assert "<script" not in t
    assert "signpath" not in t.lower() and "#code-signing" not in t


def test_landing_page_links_and_integrity():
    t = read("csrmon", "web", "index.html")
    # D49: SignPath Foundation declined (28 Nov), no SignPath wording until a certificate is granted
    assert 'id="download-integrity"' in t and "Download integrity" in t
    assert "signpath" not in t.lower() and 'id="code-signing"' not in t
    assert "SHA256SUMS" in t and "gh attestation verify" in t
    assert t.count('href="privacypolicy') >= 2
    assert "SmartScreen" in t  # until the first signed release
    assert "is an open-source companion for CKB full nodes" in t
    assert "installs next to your node in a few minutes" not in t


def test_caddy_redirects_the_privacy_policy():
    assert "redir /privacypolicy /mainnet/privacypolicy" in read("deploy", "Caddyfile.example")


def test_no_ip_hash_per_probe_and_old_hashes_cleared(tmp_path):
    db = str(tmp_path / "m.db")
    st = store_mod.Store(db)
    st._con.execute("insert into probes(runner_id, ts, slot, result, ip_hash) values('0x1', 1, 1, 'ok', '0xab')")
    st = store_mod.Store(db)
    assert st._con.execute("select count(*) from probes where ip_hash is not null").fetchone()[0] == 0
    for f in ("csrprobe.py", "prober.py"):
        assert "ip_hash(ip" not in read("csrmon", f), f


def test_discovery_salt_rotates(tmp_path):
    st = store_mod.Store(str(tmp_path / "m.db"))
    now = time.time()
    k1 = st._discovery_key("1.2.3.4", now)
    st.discovery_mark("1.2.3.4", "QmA", ts=100, ok=True)
    assert st._discovery_key("1.2.3.4", now + 86400) == k1
    later = now + store_mod.DISCOVERY_SALT_DAYS * 86400 + 1
    assert st._discovery_key("1.2.3.4", later) != k1
    assert st._con.execute("select count(*) from discovery").fetchone()[0] == 0


def test_discovery_log_has_no_address():
    assert 'discovered CSR node %s at %s' not in read("csrmon", "daemon.py")


def test_documented():
    r = read("README.md")
    assert "What the monitor stores" in r and "privacypolicy" in r
    assert "D48" in read("DECISIONS.md")
