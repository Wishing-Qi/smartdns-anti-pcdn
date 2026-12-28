#!/usr/bin/env python3
"""Convert AdGuard-AntiPCDN-Rules + custom-domains.txt into SmartDNS conf."""

from __future__ import annotations

import argparse
import pathlib
import re
import sys
import urllib.request

UPSTREAM_URL = (
    "https://raw.githubusercontent.com/xianhongtao/"
    "AdGuard-AntiPCDN-Rules/main/adguard.txt"
)

DOMAIN_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$"
)
ADGUARD_DOMAIN_RE = re.compile(r"^\|\|([^/^$\s]+)(?:\^(?:\$[^\s]*)?|\$[^\s]*)?$")


def parse_adguard_lines(lines: list[str]) -> tuple[set[str], list[str]]:
    domains: set[str] = set()
    skipped: list[str] = []

    for raw in lines:
        line = raw.strip()
        if not line or line.startswith(("!", "#", "[")):
            continue
        if line.startswith("@@"):
            skipped.append(f"allowlist: {line}")
            continue

        if line.startswith("||"):
            m = ADGUARD_DOMAIN_RE.match(line)
            if not m:
                skipped.append(f"unsupported: {line}")
                continue
            host = m.group(1).lower().rstrip(".")
        else:
            host = line.split("#", 1)[0].strip().lower().lstrip(".").rstrip(".")

        if "*" in host or not DOMAIN_RE.match(host):
            skipped.append(f"wildcard/invalid: {line}")
            continue

        domains.add(host)

    return domains, sorted(set(skipped))


def parse_custom_lines(lines: list[str]) -> tuple[set[str], list[str]]:
    domains: set[str] = set()
    skipped: list[str] = []

    for raw in lines:
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        host = line.lower().lstrip(".").rstrip(".")
        if not DOMAIN_RE.match(host):
            skipped.append(f"custom invalid: {raw.strip()}")
            continue
        domains.add(host)

    return domains, sorted(set(skipped))


def dedupe_subdomains(domains: set[str]) -> list[str]:
    """Drop domains already covered by a shorter parent suffix in the set."""
    kept: list[str] = []
    kept_set: set[str] = set()
    for d in sorted(domains, key=lambda x: (x.count("."), x)):
        parts = d.split(".")
        if any(".".join(parts[i:]) in kept_set for i in range(1, len(parts))):
            continue
        kept_set.add(d)
        kept.append(d)
    return sorted(kept)


def render_smartdns_conf(
    upstream_domains: set[str],
    custom_domains: set[str],
    skipped: list[str],
) -> str:
    all_domains = dedupe_subdomains(upstream_domains | custom_domains)
    out = [
        "# Auto-generated SmartDNS anti-PCDN config (conf.d)",
        f"# Upstream: {UPSTREAM_URL}",
        f"# Rules: {len(all_domains)} total ({len(upstream_domains)} upstream, {len(custom_domains)} custom, suffix-deduplicated)",
    ]
    if skipped:
        out.append("# Skipped rules not expressible as SmartDNS domain suffixes:")
        for item in skipped:
            out.append(f"#   - {item}")
    out.append("")
    out.extend(f"address /{d}/#" for d in all_domains)
    out.append("")
    return "\n".join(out)


def fetch_upstream(url: str) -> list[str]:
    req = urllib.request.Request(url, headers={"User-Agent": "smartdns-anti-pcdn/1.0"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        return resp.read().decode("utf-8").splitlines()


def run_self_test() -> None:
    sample_upstream = [
        "! comment",
        "||P2P.QQ.COM^$important",
        "||mcdn.bilivideo.cn^$important",
        "||*pcdn*.biliapi.net^$important",
        "||example.com/only-this-path^",
        "@@||safe.qq.com^",
        "||1.2.3.4^",
    ]
    sample_custom = [
        "# custom comment",
        "hcdn.video.qq.com  # inline comment",
        "p2p.qq.com",
        "sub.p2p.qq.com",
        "bad*wildcard.com",
    ]
    u_doms, u_skip = parse_adguard_lines(sample_upstream)
    c_doms, c_skip = parse_custom_lines(sample_custom)

    assert u_doms == {"p2p.qq.com", "mcdn.bilivideo.cn"}, u_doms
    assert len(u_skip) == 4, u_skip
    assert c_doms == {"hcdn.video.qq.com", "p2p.qq.com", "sub.p2p.qq.com"}, c_doms
    assert len(c_skip) == 1, c_skip

    rendered = render_smartdns_conf(u_doms, c_doms, u_skip + c_skip)
    assert "address /p2p.qq.com/#" in rendered
    assert "address /hcdn.video.qq.com/#" in rendered
    assert "address /mcdn.bilivideo.cn/#" in rendered
    assert "address /sub.p2p.qq.com/#" not in rendered
    assert rendered.count("address /p2p.qq.com/#") == 1
    assert "example.com" not in [
        ln for ln in rendered.splitlines() if ln.startswith("address ")
    ]
    print("self-test passed")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream-url", default=UPSTREAM_URL)
    parser.add_argument("--upstream-file", type=pathlib.Path, default=None)
    parser.add_argument(
        "--custom-file", type=pathlib.Path, default=pathlib.Path("custom-domains.txt")
    )
    parser.add_argument(
        "--output", type=pathlib.Path, default=pathlib.Path("anti-pcdn.conf")
    )
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return 0

    if args.upstream_file is not None:
        upstream_lines = args.upstream_file.read_text(encoding="utf-8").splitlines()
    else:
        upstream_lines = fetch_upstream(args.upstream_url)

    custom_lines: list[str] = []
    if args.custom_file.exists():
        custom_lines = args.custom_file.read_text(encoding="utf-8").splitlines()

    u_doms, u_skip = parse_adguard_lines(upstream_lines)
    c_doms, c_skip = parse_custom_lines(custom_lines)

    if not u_doms:
        print("ERROR: upstream yielded 0 valid domains; aborting.", file=sys.stderr)
        return 1

    content = render_smartdns_conf(u_doms, c_doms, u_skip + c_skip)
    args.output.write_text(content, encoding="utf-8", newline="\n")
    print(
        f"Wrote {args.output}: {len(u_doms | c_doms)} rules "
        f"({len(u_doms)} upstream, {len(c_doms)} custom, {len(u_skip) + len(c_skip)} skipped)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
