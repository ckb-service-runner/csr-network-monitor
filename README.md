# CSR Network Monitor (`csrmon`)

`csrmon` challenges every registered CKB Service Runner (CSR), checks that it sits beside a synced CKB full node, scores and ranks the runners, and publishes the results through a public REST API, a small web page and a weekly signed Merkle summary in an on-chain "stat cell". One process serves one network (`testnet` or `mainnet`) with its own database, key and stat cell.

The monitor is a **reputation source, not a proof**: it reports what it observed from its own vantage point.

Python ≥ 3.11, standard library only at runtime.

## What changed in v2 (CSR alignment)

v2 follows the CKB Service Runner ([ckb-service-runner/ckb-service-runner](https://github.com/ckb-service-runner/ckb-service-runner); how to fund a runner wallet is described in its README) as source of truth: CSR ping protocol v1 (secp256k1/SHA-256 text messages, `POST /v1/challenge` on port 8131, outbound `/v1/checkin` + `/v1/answer`), nodes discovered through the CKB node's `get_peers`, `p2p_verified` / `peer_connected` / `challenge_only` checks (daily check of each runner's peer through the monitor's own node), node identity proofs (`POST /v1/identity`), the CSR-compatible API (`/v1/network`, `/v1/nodes/{peer_id}`, plus `/v1/locations` with runner counts per 2° map cell), on-chain registry scanning, `POST /v1/attest` attestations and the monitor-owned config cell clock. One hostname per network. Ranking, epochs and the stat cell are unchanged. See [docs/PROTOCOL.md](docs/PROTOCOL.md).

The public page shows a world map of runner locations (dots for 2° × 2° areas, region level only; unknown locations appear only in the ranking table).

## What changed in v3 (contracts-v3)

The monitor reads **Registry v3** cells (one node ID, optional `endpoint`, 32- or 64-byte dual-lock args), signs **`CSR-ATTEST-v2`** attestations that name the stake and the registry type hash (reply gains `version`, `stake`, `registry_type_hash`), never issues attestations living longer than 8 days beyond the clock, keeps the clock of its **`csr-config-type`** config cell (new keys `config_type_code_hash`, `config_type_hash_type`, `config_type_dep_tx`, `config_type_dep_index`) and challenges registered runners at their `endpoint`. v2 registry cells are no longer accepted. See [docs/PROTOCOL.md](docs/PROTOCOL.md).

## Quick start

```sh
python3 -m venv venv && venv/bin/pip install .
cp config/monitor-testnet.toml monitor.toml   # edit paths, public_url, config_type_args, csr_registry_code_hash
venv/bin/csrmon check-config --config monitor.toml
venv/bin/csrmon keygen --config monitor.toml
venv/bin/csrmon init-db --config monitor.toml
venv/bin/csrmon run --config monitor.toml
```

Commands: `check-config`, `keygen`, `show-key`, `init-db`, `run` (each needs `--config PATH`; exit code 2 on a config error).

## Configuration

The monitor checks that every registration is backed by a live Nervos DAO deposit (`min_stake_ckb`; the deposit owner's consent is checked by the registry contract), attests only runners with such a stake and publishes its state in `/v1/nodes/{peer_id}`.

See [config/monitor-testnet.toml](config/monitor-testnet.toml) (all keys, commented). Main groups: network and paths, probing (`probe_interval_s`, `sync_threshold`), registration discovery, geolocation CSVs, node identity (`p2p_public_address`, `require_identity_proof`), API limits, ranking gates and the stat cell (disabled by default).

## Tests

```sh
python3 -m venv .venv && .venv/bin/pip install pytest && .venv/bin/python -m pytest acceptance/
node --test acceptance/phase9_format.test.mjs
```

The monitor page accepts `/?runner=<runner id>` (0x + 64 hex): it fills the runner filter, scrolls to the row and highlights it.

## What the monitor stores

The monitor stores **no IP address and no detailed location**. The IP a runner connects from is read in memory only,
to look up country, region, ASN and a 2° map cell (about 200 km). The public privacy policy (`/privacypolicy`,
`csrmon/web/privacy.html`) says the same for visitors and operators and must be kept in step with this list.

| Data | Kept for | Published |
|---|---|---|
| `runners`: runner ID, service key, peer ID, P2P key, mode, first/last seen, status, flags, country, region, ASN, 2° cell, CSR/CKB version, registration outpoint | while the runner exists (inactive after 3 days, hidden after 30) | yes, except the P2P key |
| `runners.endpoint` (inbound mode only, can contain a public IP) | while the runner is inbound | never |
| `probes`, `p2p_checks`: time, result, reason, latency, tip, lag, sync, peers, country, ASN (no IP hash) | `probe_retention_days` (90) | latest result only |
| `daily_stats`, `epochs` | no limit (ranking history) | yes; the weekly summary also on chain, permanently |
| `discovery`: salted hash of crawled node IPs, node ID, last try | salt and table renewed every 30 days | never |

The web page sets no cookies and loads nothing from other hosts; the request counter for rate limits is in memory only.
The landing page explains how to check a download (`#download-integrity`: signed `SHA256SUMS`, build attestation; no Authenticode signature yet, D49).

## Documentation

- [docs/INSTALL.md](docs/INSTALL.md) – installation, systemd, Caddy, forwarded topology
- [docs/PROTOCOL.md](docs/PROTOCOL.md) – wire contract for CSR implementers
- [DECISIONS.md](DECISIONS.md) – design decisions

Licensed under the MIT license.
