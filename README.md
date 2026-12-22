# Miner Preflight

**Track 2 — Developer Tools & Infrastructure · 2026 Bittensor Global Hackathon**

A read-only deployment readiness checker for Bittensor miners and validators.
Run it *before* you burn registration TAO: it catches the boring failures that
silently zero out incentive — loopback external IP, privileged/occupied axon
port, world-readable wallet directory, seed phrase pasted into config,
unpinned SDK, no process supervision, no log rotation, not enough disk.

It never reads wallet keys, never signs, never submits extrinsics, and needs
no TAO, no wallet and no network. Python 3.10+ standard library only.

## Quick start

```bash
python3 src/preflight.py demo                              # bundled good/bad examples
python3 src/preflight.py check examples/good-config.json   # score 95/100 READY
python3 src/preflight.py check examples/bad-config.json    # score 32/100 NOT READY, exit 1
python3 src/preflight.py check my-config.json --json       # CI-friendly JSON
python3 src/preflight.py check my-config.json --probe-network  # + endpoint DNS check
python3 -m unittest discover -s tests                      # 8 tests
```

Exit code is `1` when the verdict is NOT READY, so it drops into CI or a
deploy script as a gate: `preflight check config.json && ./start-miner.sh`.

## Checks

| Check | Fails when |
|---|---|
| Python version | < 3.10 |
| Role / NetUID | role not miner/validator, netuid not an integer |
| Network | not finney/test |
| Axon port | outside 1024–65535 (warns if already listening locally) |
| External IP | loopback / 0.0.0.0 advertised to validators |
| Wallet directory | group/world accessible (metadata only; contents never read) |
| Secrets in config | seed-phrase / private-key patterns present |
| Disk headroom | free space below your declared minimum (warn) |
| Process manager / log rotation | not declared (warn) |
| Dependency pinning | bittensor not pinned with `==` (warn) |

Every non-pass check prints a concrete fix. Score is the weighted pass rate;
any FAIL means NOT READY.

## Why this exists

Subnet health dashboards and Yuma simulators already cover "is the subnet
healthy" and "is my mechanism gameable". Nobody checks the operator's own
box before registration — yet a miner advertising 127.0.0.1 or running
unsupervised earns exactly zero while looking "deployed". Preflight is the
missing first step: deterministic, offline, reproducible.

## Roadmap to final submission (Jan 19, 2027)

- Parse real miner/validator CLI args and `.env` files, not just JSON config
- Firewall reachability probe from an external vantage point (opt-in)
- GPU/VRAM and model-cache checks per subnet requirements file
- GitHub Action wrapper + HTML report
- Bilingual (EN/ZH) fix messages for Federation hub builders

## Honest limits

- Local checks only: it cannot verify your cloud firewall/security group.
- Wallet check is permission metadata; it does not validate key correctness.
- Prototype built 2026-12-21 for Checkpoint #2; no live subnet deployment
  (not required for Track 2).

## Disclosure

New code written during the hackathon with AI assistance (implementation,
tests, docs). No pre-existing codebase. MIT license.
