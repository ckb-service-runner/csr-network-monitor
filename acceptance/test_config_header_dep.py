"""CSR 0.7.1 csr-config-type: every clock update carries the tip header as a header dep, and clock_ms is the
timestamp of that header, never ahead of it (the contract allows at most header timestamp + 600,000 ms)."""
from csrmon import configcell, csrchain, molecule
from csrmon.chain import RpcChain
from csrmon.hashing import from_hex
from fakes import FakeRpcServer, block_hash, block_ts
from test_v2_onchain import add_config_cell, env  # noqa: F401  (env is a fixture)
from test_v2_onchain import MON

MAX_CLOCK_AHEAD_MS = 600_000


def contract_accepts_clock(tx, header_ts_by_hash, old_clock):
    """The rule of csr-config-type 0.7.1 (`check_header`), restated for the test."""
    new_clock = csrchain.parse_config_cell(from_hex(tx["outputs_data"][0]))["clock_ms"]
    if new_clock < old_clock:
        return False
    if new_clock == old_clock:
        return True
    return any(new_clock <= header_ts_by_hash[h] + MAX_CLOCK_AHEAD_MS for h in tx["header_deps"])


def test_clock_update_has_tip_header_dep(env):
    fc = env["fc"]
    old = block_ts(11_000_000)
    add_config_cell(fc, clock_ms=old)
    w = configcell.ConfigCellWriter(env["st"], fc, env["c"], MON)
    h = w.update_clock()
    [tx] = env["sent"]
    assert h == molecule.tx_hash(tx)
    tip = fc.tip_number
    assert tx["header_deps"] == [block_hash(tip)]
    clock = csrchain.parse_config_cell(from_hex(tx["outputs_data"][0]))["clock_ms"]
    assert clock == block_ts(tip) and clock <= block_ts(tip)
    assert contract_accepts_clock(tx, {block_hash(tip): block_ts(tip)}, old)
    assert env["st"].get_meta("clock_ms") == str(clock)


def test_clock_only_moves_forward(env):
    fc = env["fc"]
    tip_ts = block_ts(fc.tip_number)
    for current in (tip_ts, tip_ts + 1, tip_ts + 3_600_000):
        fc.cells = []
        add_config_cell(fc, clock_ms=current)
        w = configcell.ConfigCellWriter(env["st"], fc, env["c"], MON)
        assert w.update_clock() is None
    assert env["sent"] == []


def test_clock_update_over_rpc_uses_get_tip_header(env):
    """Through the real RpcChain and the mock JSON-RPC node: hash and timestamp come from get_tip_header."""
    fc = env["fc"]
    old = block_ts(11_000_000)
    add_config_cell(fc, clock_ms=old)
    fc.forked[fc.tip_number] = "0x" + "ab" * 32          # a tip hash that differs from the default scheme
    with FakeRpcServer(fc) as rpc:
        w = configcell.ConfigCellWriter(env["st"], RpcChain(rpc.url), env["c"], MON)
        w.update_clock()
        assert "get_tip_header" in rpc.calls
    [tx] = env["sent"]
    assert tx["header_deps"] == ["0x" + "ab" * 32]
    clock = csrchain.parse_config_cell(from_hex(tx["outputs_data"][0]))["clock_ms"]
    assert clock == block_ts(fc.tip_number)
    assert contract_accepts_clock(tx, {"0x" + "ab" * 32: block_ts(fc.tip_number)}, old)
