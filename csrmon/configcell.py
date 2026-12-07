"""On-chain duties for CSR's registry: config cell clock, registry scan, attestations."""
import copy
import logging
import time

from . import crypto, csrchain, molecule, ping, protocol, stake, stat_cell
from .config import deployments_of
from .hashing import blake160, from_hex, to_hex

DAY_MS = 86_400_000
log = logging.getLogger("csrmon")


def clock_fresh(*, clock_ms, now_s, max_age_s) -> bool:
    """True when the on-chain clock is at most `max_age_s` old."""
    return now_s - clock_ms / 1000 <= max_age_s


HOUR_MS = 3_600_000
# csr-registry refuses an attestation expiring more than 8 days beyond the config cell clock
# (D24 A); one hour of margin covers the clock moving between signing and the runner's tx.
MAX_LIFETIME_MS = 8 * DAY_MS - HOUR_MS


class ConfigCellError(Exception):
    pass


def config_type_script(args, code_hash, hash_type="data2"):
    """The `csr-config-type` script of the config cell."""
    return {"code_hash": code_hash, "hash_type": hash_type, "args": args}


def config_type_hash(args, code_hash, hash_type="data2"):
    return molecule.script_hash(config_type_script(args, code_hash, hash_type))


def configured(config) -> bool:
    return bool(config.config_type_args and config.config_type_code_hash)


def deployments(config) -> list:
    """The configured deployments (config cell set), the attestation default first."""
    ds = [d for d in deployments_of(config) if configured(d)]
    return sorted(ds, key=lambda d: not d.attest_default)


def default_deployment(config):
    """The deployment that signs attestations whose request names no registry; None if none is
    configured. Its config cell clock is also the monitor's `clock_ms` in /v1/monitor."""
    ds = deployments(config)
    return ds[0] if ds else None


def config_script_of(config):
    return config_type_script(config.config_type_args, config.config_type_code_hash,
                              config.config_type_hash_type)


def config_hash_of(config):
    """Type hash of this monitor's config cell, None when not configured."""
    return molecule.script_hash(config_script_of(config)) if configured(config) else None


def registry_type_hash(code_hash, hash_type, config_id) -> str:
    """Type hash of `{code_hash, hash_type, args}`: the `csr-registry` type script, whose args are
    the `config_id` (contracts v3): the args of the config cell's `csr-config-type`, i.e.
    `config_type_args` (CSR `spec/registry.md` §2)."""
    return molecule.script_hash({"code_hash": code_hash, "hash_type": hash_type,
                                 "args": config_id})


def registry_script_of(config):
    return {"code_hash": config.csr_registry_code_hash, "hash_type": config.csr_registry_hash_type,
            "args": config.config_type_args}


def registry_hash_of(config):
    """Type hash of this monitor's `csr-registry` script, None when not configured."""
    if not configured(config) or not config.csr_registry_code_hash:
        return None
    return registry_type_hash(config.csr_registry_code_hash, config.csr_registry_hash_type,
                              config.config_type_args)


class ConfigCellWriter:
    """Keeps the config cell of one deployment current. `config` gives the monitor-wide values (fee,
    interval, sighash dep); `deployment` the cell (default: the attestation default deployment, or the
    top-level keys when none is configured)."""

    def __init__(self, store, chain, config, secret, deployment=None):
        self.store, self.chain, self.config, self.secret = store, chain, config, secret
        self.pubkey = crypto.pubkey_from_secret(secret)
        dflt = default_deployment(config)
        self.d = deployment or dflt or deployments_of(config)[0]
        # the default deployment also fills the monitor-wide meta keys (/v1/monitor clock_ms, spare)
        self.primary = dflt is None or dflt.name == self.d.name

    @property
    def name(self):
        return self.d.name

    def _set_meta(self, key, value):
        self.store.set_meta(f"deployment.{self.d.name}.{key}", str(value))
        if self.primary:
            self.store.set_meta(key, str(value))

    def find(self):
        if not configured(self.d):
            return None
        ts = config_script_of(self.d)
        for c in self.chain.get_cells(ts, "type", exact=True):
            return c
        return None

    def _cell(self):
        cell = self.find()
        if cell is None:
            raise ConfigCellError("config cell not found")
        return cell

    @staticmethod
    def _parse(cell):
        try:
            return csrchain.parse_config_cell(from_hex(cell.get("output_data") or "0x"))
        except ValueError as e:
            raise ConfigCellError(str(e)) from e

    def read_clock(self) -> int:
        cell = self._cell()
        clock_ms = self._parse(cell)["clock_ms"]
        self._set_meta("clock_ms", clock_ms)
        self._note_spare(cell)
        return clock_ms

    def _note_spare(self, cell):
        """Remember the capacity above the occupied capacity; warn when it runs low."""
        try:
            data = from_hex(cell.get("output_data") or "0x")
            spare = int(cell["output"]["capacity"], 16) - stat_cell.occupied_capacity(
                cell["output"], data)
        except (KeyError, TypeError, ValueError):
            return
        self._set_meta("config_cell_spare_shannons", spare)
        fee = self.config.clock_update_fee_shannons
        per_day = fee * 86400 / self.config.clock_update_interval_s
        if spare < 30 * per_day:
            log.warning("config cell of deployment %s has %.2f CKB spare, which covers fewer than 30"
                        " days of clock updates; refill it", self.d.name, spare / stat_cell.CKB)

    def update_clock(self):
        c, d = self.config, self.d
        cell = self._cell()
        lock = {"code_hash": c.stat_cell_sighash_code_hash,
                "hash_type": c.stat_cell_sighash_hash_type, "args": to_hex(blake160(self.pubkey))}
        out = copy.deepcopy(cell["output"])
        if out.get("type") != config_script_of(d):
            raise ConfigCellError("config cell has another type script")
        if out["lock"] != lock:
            raise ConfigCellError("config cell is not locked by the monitor key")
        parsed = self._parse(cell)
        if parsed["monitor_pubkey"] != to_hex(self.pubkey):
            raise ConfigCellError("config cell holds another monitor pubkey")
        # csr-config-type 0.7.1: a larger clock needs a header dep with clock_ms <= its timestamp
        # + 10 min. The clock is the timestamp of the very header that goes into header_deps (one
        # get_tip_header call, so the two cannot differ), never ahead of it. The older contract
        # ignores header deps, so the same transaction serves both.
        header = self.chain.tip_header()
        if not header or not header.get("hash"):
            raise ConfigCellError("tip header unavailable")
        clock_ms = header["timestamp_ms"]
        self._note_spare(cell)
        if clock_ms <= parsed["clock_ms"]:
            self._set_meta("clock_ms", parsed["clock_ms"])
            return None
        # csr-config-type: the key (bytes 0..33) is copied unchanged and the clock only moves
        # forward (checked above); the contract refuses anything else anyway.
        old = from_hex(cell["output_data"])
        data = old[:33] + clock_ms.to_bytes(8, "little") + old[41:]
        cap = int(out["capacity"], 16) - c.clock_update_fee_shannons
        out["capacity"] = hex(cap)
        if cap < stat_cell.occupied_capacity(out, data):
            raise ConfigCellError("config cell cannot pay the fee")
        if not d.config_type_dep_tx:
            raise ConfigCellError("config_type_dep_tx is not set")
        tx = {
            "version": "0x0",
            "cell_deps": [{"out_point": {"tx_hash": c.stat_cell_sighash_dep_tx,
                                         "index": hex(c.stat_cell_sighash_dep_index)},
                           "dep_type": "dep_group"},
                          {"out_point": {"tx_hash": d.config_type_dep_tx,
                                         "index": hex(d.config_type_dep_index)},
                           "dep_type": "code"}],
            "header_deps": [header["hash"]],
            "inputs": [{"since": "0x0", "previous_output": cell["out_point"]}],
            "outputs": [out],
            "outputs_data": [to_hex(data)],
            "witnesses": ["0x"],
        }
        tx = stat_cell.sign_input_group(tx, self.secret, [0])
        h = self.chain.send_transaction(tx)
        self._set_meta("config_clock_ms", clock_ms)
        self._set_meta("clock_ms", clock_ms)
        spare = cap - stat_cell.occupied_capacity(out, data)
        self._set_meta("config_cell_spare_shannons", spare)
        return h


def scan_registry(store, chain, config, monitor_pubkey):
    """Keep the Registry v3 cells of this network and monitor that are backed by a live DAO
    deposit of at least `min_stake_ckb`; the deposit owner's consent is checked by the
    `csr-registry` contract (D-A8-1), so the registry owner may differ from the deposit owner.
    The CSR-ATTEST-v2 signature names the stake and the registry type hash (D21 A).
    Every configured deployment's registry is scanned and the results are merged: during a
    redeploy a runner may be registered in both (D50)."""
    regs = [d for d in deployments(config) if d.csr_registry_code_hash]
    if not regs:
        return None
    nid = csrchain.NETWORK_IDS[config.network]
    cands, invalid = [], 0
    for d in regs:
        invalid += _scan_one(chain, config, monitor_pubkey, d, nid, cands)
    _mark_duplicate_stakes(cands)
    for r in cands:
        del r["_order"], r["_deployment"]
    good = [r for r in cands if r["status"] == "deposited"]
    store.set_registrations([{"peer_id": r["peer_id"], "service_pubkey": r["service_pubkey"],
                              "expiry_ms": r["expiry_ms"], "outpoint": r["reg_outpoint"],
                              "endpoint": r["endpoint"]}
                             for r in good])
    store.set_stakes(cands)
    store.set_meta("registry_last_scan_at", str(int(time.time())))
    return {"valid": len(good), "invalid": invalid, "no_stake": len(cands) - len(good)}


def _mark_duplicate_stakes(cands):
    """One registration per stake, the oldest wins; within one deployment as before. Across
    deployments the same stake may back the same peer once per deployment (a runner moving to the
    new deployment keeps its deposit), never another peer."""
    cands.sort(key=lambda r: (*r["_order"], r["reg_outpoint"]))
    used = {}       # stake -> (deployments, peer_id) of the first user
    for r in cands:
        if r["status"] != "deposited":
            continue
        first = used.get(r["stake_outpoint"])
        if first is None:
            used[r["stake_outpoint"]] = ({r["_deployment"]}, r["peer_id"])
        elif r["_deployment"] in first[0] or r["peer_id"] != first[1]:
            r["status"], r["reason"] = "duplicate", "stake_in_use"
        else:
            first[0].add(r["_deployment"])


def _scan_one(chain, config, monitor_pubkey, d, nid, cands) -> int:
    """Appends the candidates of the registry of deployment `d`; returns the number of invalid cells."""
    script = registry_script_of(d)
    type_hash = molecule.script_hash(script)
    invalid = 0
    for c in chain.get_cells(script, "type", exact=True):
        try:
            reg = csrchain.parse_registry_v3(from_hex(c.get("output_data") or "0x"))
            args = from_hex(c["output"]["lock"]["args"])
            if len(args) not in (32, 64):
                raise ValueError("bad lock args")
        except (ValueError, KeyError, TypeError):
            invalid += 1
            continue
        if not (reg["network"] == nid
                and csrchain.verify_registry_v3(reg, monitor_pubkey, type_hash)):
            invalid += 1
            continue
        op = c["out_point"]
        res = stake.check_stake(chain, reg["stake"], min_stake_ckb=config.min_stake_ckb)
        cands.append({"peer_id": reg["peer_id"], "service_pubkey": reg["service_pubkey"],
                      "reg_outpoint": f"{op['tx_hash']}:{int(op['index'], 16)}",
                      "expiry_ms": reg["expiry_ms"], "stake_outpoint": reg["stake"],
                      "endpoint": reg["endpoint"],
                      "status": res["status"], "capacity_ckb": res["capacity_ckb"],
                      "reason": res["reason"], "_deployment": d.name,
                      "_order": (int(c["block_number"], 16), int(c["tx_index"], 16))})
    return invalid


def attest_expiry_ms(clock_ms, validity_days) -> int:
    """Never beyond the on-chain lifetime cap (D24 A)."""
    return min(clock_ms + validity_days * DAY_MS, clock_ms + MAX_LIFETIME_MS)


class Attester:
    """POST /v1/attest. `writers` is one ConfigCellWriter or a list, one per deployment; the first
    of the attestation default deployment (or the first given) signs requests that name no
    registry."""

    def __init__(self, store, config, secret, writers):
        self.store, self.config, self.secret = store, config, secret
        ws = list(writers) if isinstance(writers, (list, tuple)) else [writers]
        if not ws:
            raise ValueError("no config cell writer")
        self.writers = sorted(ws, key=lambda w: not w.d.attest_default)
        self.writer = self.writers[0]

    def writer_for(self, registry_type_hash):
        """The writer of the deployment whose registry has this type hash; the default one for None."""
        if registry_type_hash is None:
            return self.writer
        want = registry_type_hash.lower()
        for w in self.writers:
            h = registry_hash_of(w.d)
            if h is not None and h.lower() == want:
                return w
        return None

    def handle_attest(self, body, ip, now):
        keys = ("peer_id", "service_pubkey", "binding_sig", "network", "stake")
        if not isinstance(body, dict) or not all(isinstance(body.get(k), str) for k in keys):
            return 400, {"error": "bad_request"}
        peer, svc, sig, network, stake_op = (body[k] for k in keys)
        # Optional (D50): the registry the runner registers in. Runners up to 0.7.1 send none and get
        # the attestation default deployment.
        want = body.get("registry_type_hash")
        if want is not None and not (isinstance(want, str) and len(want) == 66
                                     and want[:2] == "0x"
                                     and all(c in "0123456789abcdefABCDEF" for c in want[2:])):
            return 400, {"error": "bad_request"}
        writer = self.writer_for(want)
        if writer is None:
            return 400, {"error": "unknown_registry"}
        type_hash = registry_hash_of(writer.d)
        try:
            stake_op = csrchain.format_outpoint(*csrchain.parse_outpoint(stake_op))
        except ValueError:
            return 400, {"error": "bad_request"}
        if network != self.config.network:
            return 400, {"error": "wrong_network"}
        if not ping.verify_binding(peer, svc, network, sig):
            return 401, {"error": "bad_signature"}
        try:
            rid = protocol.runner_id(from_hex(svc))
        except Exception:
            return 401, {"error": "bad_signature"}
        runner = self.store.get_runner(rid)
        if (runner is None or runner["status"] != "active" or runner["peer_id"] != peer
                or sum(1 for p in self.store.probes(rid, since=now - 86400, until=now + 1)
                       if p["result"] == "ok") < self.config.attest_min_ok_24h):
            return 403, {"error": "not_eligible"}
        try:
            st = stake.check_stake(self.writer.chain, stake_op,
                                   min_stake_ckb=self.config.min_stake_ckb)
        except Exception:
            return 503, {"error": "chain_unavailable"}
        if st["status"] != "deposited":
            return 403, {"error": "stake_invalid", "reason": st["reason"]}
        user = self.store.stake_user(stake_op)
        if user is not None and user != peer:
            return 403, {"error": "stake_in_use"}
        rows = self.store.stakes_for(peer, svc)
        if rows and not any(r["stake_outpoint"] == stake_op and r["status"] == "deposited"
                            for r in rows):
            return 403, {"error": "stake_mismatch"}
        last = self.store.last_issued(peer, svc)
        if (last is not None and 0 <= now - last["issued_at"] < self.config.attest_cache_s
                and last["attestation"].get("version") == 2
                and last["attestation"].get("stake") == stake_op
                and type_hash is not None
                and str(last["attestation"].get("registry_type_hash")).lower() == type_hash.lower()):
            return 200, last["attestation"]
        try:
            clock_ms = writer.read_clock()
        except Exception:
            return 503, {"error": "chain_unavailable"}
        if not clock_fresh(clock_ms=clock_ms, now_s=now,
                           max_age_s=self.config.attest_max_clock_age_s):
            return 503, {"error": "clock_stale"}
        if type_hash is None:
            return 503, {"error": "unavailable"}
        att = csrchain.sign_attestation_v2(
            self.secret, peer_id=peer, service_pubkey=svc, network=network,
            expiry_ms=attest_expiry_ms(clock_ms, self.config.attest_validity_days),
            stake=stake_op, registry_type_hash=type_hash)
        self.store.save_issued(peer, svc, issued_at=now, attestation=att)
        return 200, att
