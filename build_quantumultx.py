"""Build native Quantumult X filters from the selected Surge outputs."""
from pathlib import Path

KINDS = {
    "DOMAIN": "host",
    "DOMAIN-SUFFIX": "host-suffix",
    "DOMAIN-KEYWORD": "host-keyword",
    "DOMAIN-WILDCARD": "host-wildcard",
    "IP-CIDR": "ip-cidr",
    "IP-CIDR6": "ip6-cidr",
}


def convert(line, policy):
    kind, _, value = line.strip().partition(",")
    if kind not in KINDS or not value.strip() or "," in value:
        raise ValueError(f"Unexpected generated Surge rule: {line!r}")
    return f"{KINDS[kind]}, {value.strip()}, {policy}\n"


def build():
    target = Path("quantumultx")
    assets = Path("qx-assets")
    target.mkdir(exist_ok=True)
    assets.mkdir(exist_ok=True)
    sources = sorted(Path("surge").glob("*.list"))
    for source in sources:
        # [filter_remote] force-policy overrides this fallback.
        policy = "direct" if source.stem in {"mydirect", "mylan", "myapple", "cn", "mycn"} else "proxy"
        dest = target / source.name
        count = 0
        with source.open(encoding="utf-8") as src, dest.open("w", encoding="utf-8") as out:
            for line in src:
                if line.strip() and not line.lstrip().startswith(("#", ";", "//")):
                    out.write(convert(line, policy))
                    count += 1
        if not count:
            raise ValueError(f"Empty filter: {source}")
        # Release assets share a flat namespace with Surge.
        (assets / f"{source.stem}.qx.list").write_bytes(dest.read_bytes())
        print(f"{dest}: {count} rules ({policy})")
    if {p.name for p in target.glob("*.list")} != {p.name for p in sources}:
        raise ValueError("Quantumult X and Surge category names differ")
    print(f"Quantumult X: {len(sources)} filters")


if __name__ == "__main__":
    build()
