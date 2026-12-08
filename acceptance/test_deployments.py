"""D50: several CSR deployments on one network (the 0.7.1 testnet redeploy). The monitor keeps the config cell clock
of every configured deployment current, scans every registry and signs attestations for the registry the request
names (default: the attestation default deployment). Offline: fake chain and mock RPC node."""
import json

import pytest

from csrmon import api as api_mod
from csrmon import configcell, csrchain, molecule
from csrmon import config as config_mod, store as store_mod
from csrmon.daemon import Daemon
from csrmon.hashing import from_hex, to_hex
from fakes import FakeRpcServer, block_hash, block_ts, cell
from fakes_stake import FakeChainStake, dao_live, dual_lock
from fakes_v3 import registry_v3_data
from test_v2_onchain import (MON, MON_PK_B, NOW, STAKE_OK, attest_body, eligible_runner, monitor_lock, pk,
                             stake_of)

CKB = 10 ** 8
SIGHASH_DEP = "0x" + "5d" * 32
OLD = {"name": "0.7.0", "config_type_args": "0x" + "a9" * 32, "config_type_code_hash": "0x" + "c7" * 32,
       "config_type_dep_tx": "0x" + "6d" * 32, "csr_registry_code_hash": "0x" + "47" * 32}
NEW = {"name": "0.7.1", "config_type_args": "0x" + "b1" * 32, "config_type_code_hash": "0x" + "d7" * 32,
       "config_type_dep_tx": "0x" + "7d" * 32, "config_type_dep_index": 2,
       "csr_registry_code_hash": "0x" + "48" * 32}


def ctype(d):
    return configcell.config_type_script(d["config_type_args"], d["config_type_code_hash"])


def rhash(d):
    return configcell.registry_type_hash(d["csr_registry_code_hash"], "data2", d["config_type_args"])


def toml_value(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    return json.dumps(v) if isinstance(v, str) else str(v)


def write_config(tmp_path, deployments=None, top=None, extra=()):
    lines = ['network = "testnet"', 'public_url = "https://monitor-testnet.vericell.net"',
             f'db_path = "{tmp_path}/t.db"', f'key_path = "{tmp_path}/k.key"',
             f'stat_cell_sighash_dep_tx = "{SIGHASH_DEP}"', "clock_update_fee_shannons = 100000", *extra]
    for k, v in (top or {}).items():
        lines.append(f"{k} = {toml_value(v)}")
    for d in deployments or ():
        lines.append("[[deployments]]")
        lines += [f"{k} = {toml_value(v)}" for k, v in d.items()]
    (tmp_path / "c.toml").write_text("\n".join(lines) + "\n")
    return str(tmp_path / "c.toml")


def load(tmp_path, **kw):
    return config_mod.load_config(write_config(tmp_path, **kw))


def add_config_cell(fc, d, clock_ms, tx_byte):
    fc.cells.append(cell(ctype(d), to_hex(csrchain.config_cell_data(MON_PK_B, clock_ms)),
                         "0x" + f"{tx_byte:02x}" * 32, 0, capacity=10_000 * CKB, lock=monitor_lock()))


def chain():
    fc = FakeChainStake(tip=12_000_000)
    fc.on_send = lambda tx: molecule.tx_hash(tx)
    return fc


def daemon_for(c, st, fc):
    """A Daemon with the clock task's state, without sockets or threads."""
    d = Daemon(c)
    d.store, d.chain = st, fc
    d.cell_writers = [configcell.ConfigCellWriter(st, fc, c, MON, x) for x in configcell.deployments(c)]
    return d


def clock_of(tx):
    return csrchain.parse_config_cell(from_hex(tx["outputs_data"][0]))["clock_ms"]


# ---------- config ----------

def test_config_deployments_list(tmp_path):
    c = load(tmp_path, deployments=[OLD, NEW])
    ds = configcell.deployments(c)
    assert [d.name for d in ds] == ["0.7.0", "0.7.1"]
    assert ds[0].attest_default and not ds[1].attest_default       # the first one by default
    assert ds[1].config_type_dep_index == 2 and ds[1].config_type_hash_type == "data2"
    assert configcell.default_deployment(c).name == "0.7.0"
    c = load(tmp_path, deployments=[OLD, {**NEW, "attest_default": True}])
    assert [d.name for d in configcell.deployments(c)] == ["0.7.1", "0.7.0"]


def test_config_top_level_is_one_deployment(tmp_path):
    top = {k: v for k, v in OLD.items() if k != "name"}
    c = load(tmp_path, top=top)
    [d] = configcell.deployments(c)
    assert d.name == "default" and d.attest_default and d.config_type_args == OLD["config_type_args"]
    assert configcell.deployments(load(tmp_path)) == []      # nothing configured


@pytest.mark.parametrize("deps,top,msg", [
    ([OLD], {"config_type_args": OLD["config_type_args"]}, "set at the top level"),
    ([OLD, {**NEW, "name": "0.7.0"}], None, "same 'name'"),
    ([OLD, {**NEW, "config_type_args": OLD["config_type_args"]}], None, "same 'config_type_args'"),
    ([{**OLD, "attest_default": True}, {**NEW, "attest_default": True}], None, "at most one"),
    ([{k: v for k, v in NEW.items() if k != "config_type_dep_tx"}], None, "'config_type_dep_tx' is required"),
    ([{k: v for k, v in NEW.items() if k != "name"}], None, "'name' is required"),
    ([{**NEW, "csr_registry_code_hash": "0x12"}], None, "32 bytes hex"),
    ([{**NEW, "config_type_hash_type": "sha"}], None, "must be one of"),
    ([{**NEW, "colour": "red"}], None, "unknown key 'colour'"),
])
def test_config_deployments_refused(tmp_path, deps, top, msg):
    with pytest.raises(config_mod.ConfigError, match=msg):
        load(tmp_path, deployments=deps, top=top)


# ---------- clock updates ----------

def test_two_deployments_both_updated(tmp_path):
    c = load(tmp_path, deployments=[OLD, NEW])
    st, fc = store_mod.Store(c.db_path), chain()
    add_config_cell(fc, OLD, block_ts(11_000_000), 0xc0)
    add_config_cell(fc, NEW, block_ts(11_500_000), 0xc1)
    daemon_for(c, st, fc)._clock(NOW)
    assert len(fc.sent) == 2
    tip = fc.tip_number
    by_type = {tx["outputs"][0]["type"]["args"]: tx for tx in fc.sent}
    for d, tx_byte in ((OLD, 0xc0), (NEW, 0xc1)):
        tx = by_type[d["config_type_args"]]
        assert tx["outputs"][0]["type"] == ctype(d)
        assert tx["inputs"][0]["previous_output"] == {"tx_hash": "0x" + f"{tx_byte:02x}" * 32, "index": "0x0"}
        assert tx["cell_deps"][1] == {"out_point": {"tx_hash": d["config_type_dep_tx"],
                                                    "index": hex(d.get("config_type_dep_index", 0))},
                                      "dep_type": "code"}
        assert tx["header_deps"] == [block_hash(tip)]
        assert clock_of(tx) == block_ts(tip) <= block_ts(tip)
    # per-deployment meta; the default (first) deployment also fills the monitor-wide keys
    assert st.get_meta("deployment.0.7.0.clock_ms") == str(block_ts(tip))
    assert st.get_meta("deployment.0.7.1.clock_ms") == str(block_ts(tip))
    assert st.get_meta("clock_ms") == str(block_ts(tip))


def test_two_deployments_over_mock_node(tmp_path):
    """Both updates through the real RpcChain against the mock JSON-RPC node."""
    from csrmon.chain import RpcChain
    c = load(tmp_path, deployments=[OLD, NEW])
    st, fc = store_mod.Store(c.db_path), chain()
    add_config_cell(fc, OLD, block_ts(11_000_000), 0xc0)
    add_config_cell(fc, NEW, block_ts(11_000_000), 0xc1)
    with FakeRpcServer(fc) as rpc:
        rc = RpcChain(rpc.url)
        d = daemon_for(c, st, rc)
        d._clock(NOW)
    assert sorted(tx["outputs"][0]["type"]["args"] for tx in fc.sent) == sorted(
        [OLD["config_type_args"], NEW["config_type_args"]])
    assert all(tx["header_deps"] == [block_hash(fc.tip_number)] for tx in fc.sent)
    assert all(clock_of(tx) == block_ts(fc.tip_number) for tx in fc.sent)


def test_old_deployment_alone_top_level(tmp_path):
    """Today's config (top-level keys, no [[deployments]]) keeps working unchanged."""
    c = load(tmp_path, top={k: v for k, v in OLD.items() if k != "name"})
    st, fc = store_mod.Store(c.db_path), chain()
    add_config_cell(fc, OLD, block_ts(11_000_000), 0xc0)
    daemon_for(c, st, fc)._clock(NOW)
    [tx] = fc.sent
    assert tx["outputs"][0]["type"] == ctype(OLD)
    assert tx["header_deps"] == [block_hash(fc.tip_number)]
    assert st.get_meta("clock_ms") == str(block_ts(fc.tip_number))


def test_old_deployment_alone_in_list(tmp_path):
    """After the new deployment is retired again, or before it is added: a list of one."""
    c = load(tmp_path, deployments=[OLD])
    st, fc = store_mod.Store(c.db_path), chain()
    add_config_cell(fc, OLD, block_ts(11_000_000), 0xc0)
    daemon_for(c, st, fc)._clock(NOW)
    [tx] = fc.sent
    assert tx["outputs"][0]["type"] == ctype(OLD) and tx["header_deps"] == [block_hash(fc.tip_number)]


def test_one_deployment_failing_does_not_stop_the_other(tmp_path):
    c = load(tmp_path, deployments=[OLD, NEW])
    st, fc = store_mod.Store(c.db_path), chain()
    add_config_cell(fc, NEW, block_ts(11_000_000), 0xc1)        # the old cell is missing
    daemon_for(c, st, fc)._clock(NOW)
    [tx] = fc.sent
    assert tx["outputs"][0]["type"] == ctype(NEW)


# ---------- attestations ----------

def attest_env(tmp_path, deps=(OLD, NEW)):
    c = load(tmp_path, deployments=list(deps))
    st, fc = store_mod.Store(c.db_path), chain()
    add_config_cell(fc, OLD, NOW * 1000, 0xc0)
    add_config_cell(fc, NEW, NOW * 1000 + 5000, 0xc1)
    fc.live[STAKE_OK] = dao_live(1, 10_000)
    writers = [configcell.ConfigCellWriter(st, fc, c, MON, d) for d in configcell.deployments(c)]
    eligible_runner(st, 1, "QmA")
    return c, st, fc, configcell.Attester(st, c, MON, writers)


def test_attest_default_and_named_registry(tmp_path):
    c, st, fc, att = attest_env(tmp_path)
    # a request without registry_type_hash (runners up to 0.7.0): the default deployment
    status, body = att.handle_attest(attest_body(1, "QmA"), "ip", NOW)
    assert status == 200 and body["registry_type_hash"] == rhash(OLD)
    assert body["expiry_ms"] == NOW * 1000 + 7 * 86400000
    # naming the new registry: its type hash and the clock of its own config cell; the cache of the
    # other deployment is not returned
    req = {**attest_body(1, "QmA"), "registry_type_hash": rhash(NEW).upper().replace("0X", "0x")}
    status, body2 = att.handle_attest(req, "ip", NOW + 10)
    assert status == 200 and body2["registry_type_hash"] == rhash(NEW)
    assert body2["expiry_ms"] == NOW * 1000 + 5000 + 7 * 86400000
    assert csrchain.verify_attestation_v2(body2, to_hex(MON_PK_B))
    # each is cached on its own
    assert att.handle_attest(attest_body(1, "QmA"), "ip", NOW + 20) == (200, body)
    assert att.handle_attest(req, "ip", NOW + 20) == (200, body2)
    # naming the old registry explicitly
    req_old = {**attest_body(1, "QmA"), "registry_type_hash": rhash(OLD)}
    assert att.handle_attest(req_old, "ip", NOW + 20) == (200, body)


def test_attest_default_switch(tmp_path):
    """attest_default = true on the new deployment: requests without a hash get the new registry."""
    _, _, _, att = attest_env(tmp_path, deps=(OLD, {**NEW, "attest_default": True}))
    status, body = att.handle_attest(attest_body(1, "QmA"), "ip", NOW)
    assert status == 200 and body["registry_type_hash"] == rhash(NEW)


def test_attest_unknown_or_bad_registry(tmp_path):
    _, _, fc, att = attest_env(tmp_path)
    unknown = {**attest_body(1, "QmA"), "registry_type_hash": "0x" + "77" * 32}
    assert att.handle_attest(unknown, "ip", NOW) == (400, {"error": "unknown_registry"})
    for bad in ("0x12", 5, "77" * 33):
        assert att.handle_attest({**attest_body(1, "QmA"), "registry_type_hash": bad}, "ip", NOW) == \
            (400, {"error": "bad_request"})


def test_attest_old_deployment_alone(tmp_path):
    _, _, _, att = attest_env(tmp_path, deps=(OLD,))
    status, body = att.handle_attest(attest_body(1, "QmA"), "ip", NOW)
    assert status == 200 and body["registry_type_hash"] == rhash(OLD)
    new = {**attest_body(1, "QmA"), "registry_type_hash": rhash(NEW)}
    assert att.handle_attest(new, "ip", NOW) == (400, {"error": "unknown_registry"})


def test_attest_field_matches_new(tmp_path):
    _, _, _, att = attest_env(tmp_path)
    status, body = att.handle_attest({**attest_body(1, "QmA"), "registry_type_hash": rhash(NEW)}, "ip", NOW)
    assert status == 200 and body["registry_type_hash"] == rhash(NEW)
    assert body["expiry_ms"] == NOW * 1000 + 5000 + 7 * 86400000      # the new config cell's clock
    assert csrchain.verify_attestation_v2(body, to_hex(MON_PK_B))


def test_attest_field_matches_old(tmp_path):
    """Naming the old registry gets it even when the new deployment is the default."""
    _, _, _, att = attest_env(tmp_path, deps=(OLD, {**NEW, "attest_default": True}))
    status, body = att.handle_attest({**attest_body(1, "QmA"), "registry_type_hash": rhash(OLD)}, "ip", NOW)
    assert status == 200 and body["registry_type_hash"] == rhash(OLD)
    assert body["expiry_ms"] == NOW * 1000 + 7 * 86400000             # the old config cell's clock
    assert csrchain.verify_attestation_v2(body, to_hex(MON_PK_B))


def test_attest_field_absent_uses_default(tmp_path):
    for deps, want in (((OLD, NEW), OLD), (({**OLD, "attest_default": True}, NEW), OLD),
                       ((OLD, {**NEW, "attest_default": True}), NEW)):
        sub = tmp_path / want["name"] / str(len(deps[0]))
        sub.mkdir(parents=True, exist_ok=True)
        _, _, _, att = attest_env(sub, deps=deps)
        body = attest_body(1, "QmA")
        assert "registry_type_hash" not in body
        status, reply = att.handle_attest(body, "ip", NOW)
        assert status == 200 and reply["registry_type_hash"] == rhash(want)


def test_attest_unknown_registry_touches_nothing(tmp_path):
    """Refused before any chain read; nothing signed, cached or sent; also with the chain down."""
    _, st, fc, att = attest_env(tmp_path)
    unknown = {**attest_body(1, "QmA"), "registry_type_hash": "0x" + "77" * 32}
    assert att.handle_attest(unknown, "ip", NOW) == (400, {"error": "unknown_registry"})
    assert fc.live_calls == [] and fc.sent == []
    assert st.last_issued("QmA", attest_body(1, "QmA")["service_pubkey"]) is None
    fc.fail = True
    assert att.handle_attest(unknown, "ip", NOW) == (400, {"error": "unknown_registry"})


def test_attest_field_does_not_bypass_checks(tmp_path):
    """A valid registry_type_hash is only a claim: every other check still applies."""
    c, st, fc, att = attest_env(tmp_path)
    claim = {"registry_type_hash": rhash(NEW)}
    # not an eligible runner
    assert att.handle_attest({**attest_body(2, "QmB"), **claim}, "ip", NOW) == (403, {"error": "not_eligible"})
    # wrong network, bad binding signature
    assert att.handle_attest({**attest_body(1, "QmA", network="mainnet"), **claim}, "ip", NOW) == \
        (400, {"error": "wrong_network"})
    forged = {**attest_body(1, "QmA"), **claim, "binding_sig": attest_body(2, "QmA")["binding_sig"]}
    assert att.handle_attest(forged, "ip", NOW)[0] == 401
    # stake not deposited
    fc.live[STAKE_OK] = {"cell": None, "status": "dead"}
    status, body = att.handle_attest({**attest_body(1, "QmA"), **claim}, "ip", NOW)
    assert status == 403 and body["error"] == "stake_invalid"
    # chain down: no attestation
    fc.live[STAKE_OK] = dao_live(1, 10_000)
    fc.fail = True
    assert att.handle_attest({**attest_body(1, "QmA"), **claim}, "ip", NOW) == \
        (503, {"error": "chain_unavailable"})
    assert st.last_issued("QmA", attest_body(1, "QmA")["service_pubkey"]) is None


def test_attest_transition_both_runner_versions(tmp_path):
    """attest_default = the old deployment: a 0.7.0 runner (no field) and a 0.7.1 runner (field = new
    registry type hash) both get attestations that the registry they register in accepts, and the
    other registry does not."""
    _, _, _, att = attest_env(tmp_path, deps=({**OLD, "attest_default": True}, NEW))
    eligible_runner(att.store, 2, "QmB")
    # each runner needs its own stake (one deposit, one registration)
    stake_b = "0x" + "5f" * 32 + ":1"
    att.writer.chain.live[stake_b] = dao_live(2, 10_000)
    s70, a70 = att.handle_attest(attest_body(1, "QmA"), "ip", NOW)
    s71, a71 = att.handle_attest({**attest_body(2, "QmB"), "stake": stake_b,
                                   "registry_type_hash": rhash(NEW)}, "ip", NOW)
    assert (s70, s71) == (200, 200)
    assert a70["registry_type_hash"] == rhash(OLD) and a71["registry_type_hash"] == rhash(NEW)
    for a, own, other in ((a70, OLD, NEW), (a71, NEW, OLD)):
        assert csrchain.verify_attestation_v2(a, to_hex(MON_PK_B))
        reg = {"peer_id": a["peer_id"], "service_pubkey": a["service_pubkey"], "network": a["network_id"],
               "expiry_ms": a["expiry_ms"], "stake": a["stake"], "attestation_sig": a["signature"]}
        assert csrchain.verify_registry_v3(reg, MON_PK_B, rhash(own))
        assert not csrchain.verify_registry_v3(reg, MON_PK_B, rhash(other))


# ---------- registry scan ----------

def registry_cell(d, peer, svc_n, tx_byte, stake_byte=None, block=1):
    rtype = {"code_hash": d["csr_registry_code_hash"], "hash_type": "data2", "args": d["config_type_args"]}
    data = registry_v3_data(MON, peer=peer, service_pubkey=pk(svc_n), stake=stake_of(stake_byte or tx_byte),
                            expiry_ms=NOW * 1000 + 7 * 86400000, type_hash=rhash(d), network_id=1)
    return cell(rtype, data, "0x" + f"{tx_byte:02x}" * 32, 0, lock=dual_lock(svc_n), block=block)


def test_scan_both_registries(tmp_path):
    c = load(tmp_path, deployments=[OLD, NEW])
    st, fc = store_mod.Store(c.db_path), chain()
    fc.cells = [
        registry_cell(OLD, "QmOld", 1, 1, block=1),
        registry_cell(NEW, "QmNew", 2, 2, block=2),
        registry_cell(OLD, "QmMove", 3, 3, block=3),
        registry_cell(NEW, "QmMove", 3, 4, stake_byte=3, block=4),       # same peer, same stake, new registry
        registry_cell(NEW, "QmThief", 5, 5, stake_byte=1, block=5),      # another peer, QmOld's stake
        registry_cell(OLD, "QmOld", 1, 6, stake_byte=1, block=6),        # second cell, same registry and stake
    ]
    for b in (1, 2, 3, 5, 6):
        fc.live[stake_of(b)] = dao_live(b, 10_000)
    r = configcell.scan_registry(st, fc, c, MON_PK_B)
    assert r == {"valid": 4, "invalid": 0, "no_stake": 2}
    stakes = {x["reg_outpoint"]: (x["peer_id"], x["status"]) for x in st._all(
        "select * from registry_stakes", ())}
    assert stakes["0x" + "01" * 32 + ":0"] == ("QmOld", "deposited")
    assert stakes["0x" + "02" * 32 + ":0"] == ("QmNew", "deposited")
    assert stakes["0x" + "03" * 32 + ":0"] == ("QmMove", "deposited")
    assert stakes["0x" + "04" * 32 + ":0"] == ("QmMove", "deposited")
    assert stakes["0x" + "05" * 32 + ":0"] == ("QmThief", "duplicate")
    assert stakes["0x" + "06" * 32 + ":0"] == ("QmOld", "duplicate")
    assert {x["peer_id"] for x in st._all("select peer_id from registrations", ())} == {"QmOld", "QmNew", "QmMove"}


def test_scan_old_registry_alone(tmp_path):
    c = load(tmp_path, deployments=[OLD])
    st, fc = store_mod.Store(c.db_path), chain()
    fc.cells = [registry_cell(OLD, "QmOld", 1, 1), registry_cell(NEW, "QmNew", 2, 2)]
    fc.live[stake_of(1)] = dao_live(1, 10_000)
    fc.live[stake_of(2)] = dao_live(2, 10_000)
    assert configcell.scan_registry(st, fc, c, MON_PK_B) == {"valid": 1, "invalid": 0, "no_stake": 0}


# ---------- /v1/monitor ----------

def test_monitor_endpoint_lists_deployments(tmp_path):
    c = load(tmp_path, deployments=[OLD, {**NEW, "attest_default": True}])
    st, fc = store_mod.Store(c.db_path), chain()
    st.set_meta("deployment.0.7.0.clock_ms", str(NOW * 1000 - 60_000))
    st.set_meta("deployment.0.7.1.clock_ms", str(NOW * 1000))
    a = api_mod.Api(st, c, MON, chain=fc, clock=lambda: NOW)
    status, _, data = a.handle("GET", "/v1/monitor", {}, b"", "1.1.1.1")
    mon = json.loads(data)
    assert status == 200
    # the single fields name the attestation default deployment
    assert mon["csr_registry_type_hash"] == rhash(NEW)
    assert mon["csr_config_type_hash"] == molecule.script_hash(ctype(NEW))
    assert mon["csr_registry_code_hash"] == NEW["csr_registry_code_hash"]
    assert [(d["name"], d["attest_default"], d["csr_registry_type_hash"], d["clock_age_s"])
            for d in mon["deployments"]] == [("0.7.1", True, rhash(NEW), 0), ("0.7.0", False, rhash(OLD), 60)]
