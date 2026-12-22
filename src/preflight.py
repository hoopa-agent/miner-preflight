#!/usr/bin/env python3
"""Miner Preflight — deployment readiness checker for Bittensor miners/validators.

Read-only. Never reads wallet keys, never signs, never submits extrinsics.
Standard library only, Python 3.10+.

Usage:
  python3 src/preflight.py check examples/good-config.json
  python3 src/preflight.py check examples/bad-config.json --json
  python3 src/preflight.py demo
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import socket
import stat
import sys
from dataclasses import dataclass, field, asdict
from pathlib import Path

PASS, WARN, FAIL = "PASS", "WARN", "FAIL"
WEIGHTS = {PASS: 1.0, WARN: 0.5, FAIL: 0.0}
SECRET_PATTERNS = [
    (re.compile(r"mnemonic|seed[_ ]?phrase|private[_ ]?key", re.I), "seed/private-key field present in config"),
    (re.compile(r"\b0x[0-9a-fA-F]{64}\b"), "64-hex string that looks like a private key"),
]


@dataclass
class Check:
    id: str
    title: str
    status: str
    detail: str
    fix: str = ""


@dataclass
class Report:
    project: str
    role: str
    checks: list = field(default_factory=list)

    def add(self, cid, title, status, detail, fix=""):
        self.checks.append(Check(cid, title, status, detail, fix))

    @property
    def score(self) -> int:
        if not self.checks:
            return 0
        return round(100 * sum(WEIGHTS[c.status] for c in self.checks) / len(self.checks))

    @property
    def verdict(self) -> str:
        fails = sum(1 for c in self.checks if c.status == FAIL)
        if fails:
            return "NOT READY"
        return "READY" if self.score >= 85 else "READY WITH WARNINGS"

    def to_dict(self):
        return {"project": self.project, "role": self.role, "score": self.score,
                "verdict": self.verdict, "checks": [asdict(c) for c in self.checks]}

    def render(self) -> str:
        lines = [f"Miner Preflight — {self.project} ({self.role})",
                 f"Score: {self.score}/100   Verdict: {self.verdict}", ""]
        icon = {PASS: "✓", WARN: "!", FAIL: "✗"}
        for c in self.checks:
            lines.append(f"[{icon[c.status]}] {c.title}: {c.detail}")
            if c.fix and c.status != PASS:
                lines.append(f"    fix: {c.fix}")
        return "\n".join(lines)


def port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.3)
        return s.connect_ex(("127.0.0.1", port)) != 0


def check_config(cfg: dict, base: Path, probe_network: bool = False) -> Report:
    role = str(cfg.get("role", "miner")).lower()
    rep = Report(project=str(cfg.get("project", "unnamed")), role=role)

    # 1. Python version
    v = sys.version_info
    ok = v >= (3, 10)
    rep.add("python", "Python version", PASS if ok else FAIL,
            f"{platform.python_version()} (need >=3.10)",
            "Install Python 3.10+ in a venv before registering.")

    # 2. Role / netuid sanity
    netuid = cfg.get("netuid")
    if role not in ("miner", "validator"):
        rep.add("role", "Role", FAIL, f"role={role!r} not miner/validator", "Set role to miner or validator.")
    elif not isinstance(netuid, int) or netuid < 0:
        rep.add("role", "Role / NetUID", FAIL, f"role={role}, netuid={netuid!r}",
                "Set an integer netuid for the subnet you will join.")
    else:
        rep.add("role", "Role / NetUID", PASS, f"{role} on netuid {netuid}")

    # 3. Network target
    network = str(cfg.get("network", "")).lower()
    if network in ("finney", "test", "testnet", "mainnet"):
        rep.add("network", "Network", PASS, network)
    else:
        rep.add("network", "Network", FAIL, f"network={network!r}",
                "Set network to 'finney' (mainnet) or 'test' (testnet).")

    # 4. Axon port
    port = cfg.get("axon_port")
    if not isinstance(port, int) or not (1024 <= port <= 65535):
        rep.add("axon_port", "Axon port", FAIL, f"axon_port={port!r}",
                "Pick a port in 1024-65535 and open it in your firewall/security group.")
    elif not port_free(port):
        rep.add("axon_port", "Axon port", WARN, f"port {port} already in use locally",
                "Another process is listening; stop it or choose a free port.")
    else:
        rep.add("axon_port", "Axon port", PASS, f"port {port} free locally (firewall not checked)")

    # 5. External IP / endpoint advertised
    ext = cfg.get("external_ip")
    if not ext:
        rep.add("external_ip", "External IP", WARN, "not set; validators may not reach your axon",
                "Set external_ip to the public IP validators should dial.")
    elif ext in ("127.0.0.1", "0.0.0.0", "localhost"):
        rep.add("external_ip", "External IP", FAIL, f"external_ip={ext} is not publicly reachable",
                "Advertise your public IP, not loopback/any-address.")
    else:
        rep.add("external_ip", "External IP", PASS, str(ext))

    # 6. Wallet directory permissions (metadata only — keys are never read)
    wallet_dir = cfg.get("wallet_dir")
    if not wallet_dir:
        rep.add("wallet", "Wallet directory", WARN, "wallet_dir not set",
                "Point wallet_dir at your ~/.bittensor/wallets/<name> directory.")
    else:
        p = Path(os.path.expanduser(str(wallet_dir)))
        if not p.is_dir():
            rep.add("wallet", "Wallet directory", WARN, f"{p} does not exist yet",
                    "Create the wallet before registration; preflight only checks metadata.")
        else:
            mode = stat.S_IMODE(p.stat().st_mode)
            if mode & 0o077:
                rep.add("wallet", "Wallet directory", FAIL,
                        f"{p} mode {oct(mode)} is group/world accessible",
                        f"chmod 700 {p} — wallet material must be owner-only.")
            else:
                rep.add("wallet", "Wallet directory", PASS, f"{p} mode {oct(mode)} (contents not read)")

    # 7. Secrets leaked into config
    blob = json.dumps(cfg)
    hits = [msg for pat, msg in SECRET_PATTERNS if pat.search(blob)]
    if hits:
        rep.add("secrets", "Secrets in config", FAIL, "; ".join(hits),
                "Remove secrets from config; keep them only in the wallet directory / env.")
    else:
        rep.add("secrets", "Secrets in config", PASS, "no seed/private-key patterns found")

    # 8. Disk headroom
    free_gb = shutil.disk_usage(str(base)).free / 1e9
    need = float(cfg.get("min_disk_gb", 10))
    rep.add("disk", "Disk headroom", PASS if free_gb >= need else WARN,
            f"{free_gb:.1f} GB free here (config asks {need:.0f} GB)",
            "Free space or move the node to a bigger volume; logs/models grow.")

    # 9. Process supervision + log rotation
    sup = cfg.get("process_manager")
    rep.add("supervision", "Process manager", PASS if sup else WARN,
            str(sup) if sup else "none declared; a crash means silent downtime and lost incentive",
            "Run under pm2/systemd/docker with restart-on-failure.")
    rep.add("logs", "Log rotation", PASS if cfg.get("log_rotation") else WARN,
            "declared" if cfg.get("log_rotation") else "not declared",
            "Enable log rotation so a full disk does not kill the miner.")

    # 10. Dependency pinning
    req = cfg.get("requirements_file")
    if not req:
        rep.add("deps", "Dependency pinning", WARN, "no requirements_file declared",
                "Pin bittensor SDK version; unpinned upgrades break miners mid-epoch.")
    else:
        rp = base / str(req)
        if not rp.is_file():
            rep.add("deps", "Dependency pinning", WARN, f"{req} not found next to config",
                    "Commit the pinned requirements file with the config.")
        else:
            text = rp.read_text(errors="ignore")
            pinned = bool(re.search(r"bittensor\s*==\s*[\d.]+", text))
            rep.add("deps", "Dependency pinning", PASS if pinned else WARN,
                    "bittensor pinned" if pinned else "bittensor not pinned with ==",
                    "Pin e.g. bittensor==<version> so deploys are reproducible.")

    # 11. Optional live endpoint probe (off by default; read-only TCP)
    if probe_network:
        host = cfg.get("subtensor_endpoint", "entrypoint-finney.opentensor.ai")
        try:
            socket.getaddrinfo(host, 443)
            rep.add("endpoint", "Subtensor endpoint DNS", PASS, f"{host} resolves")
        except OSError as e:
            rep.add("endpoint", "Subtensor endpoint DNS", WARN, f"{host}: {e}",
                    "Check DNS/firewall; the node cannot sync without the endpoint.")
    return rep


def load_config(path: Path) -> dict:
    return json.loads(path.read_text())


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="preflight", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="check a config JSON")
    c.add_argument("config")
    c.add_argument("--json", action="store_true")
    c.add_argument("--probe-network", action="store_true", help="also resolve subtensor endpoint DNS")
    sub.add_parser("demo", help="run bundled good/bad examples")
    args = ap.parse_args(argv)

    here = Path(__file__).resolve().parent.parent
    if args.cmd == "demo":
        for name in ("good-config.json", "bad-config.json"):
            p = here / "examples" / name
            print(check_config(load_config(p), p.parent).render(), "\n")
        return 0
    p = Path(args.config)
    rep = check_config(load_config(p), p.resolve().parent, probe_network=args.probe_network)
    print(json.dumps(rep.to_dict(), indent=2) if args.json else rep.render())
    return 0 if rep.verdict != "NOT READY" else 1


if __name__ == "__main__":
    raise SystemExit(main())
