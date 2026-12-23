# Quantumult X

Every Surge category gets a native Quantumult X filter with the same filename in the release branch under `quantumultx/`. Changes to Surge selection and attribute groups carry over automatically. No resource parser is required.

```ini
[filter_remote]
https://raw.githubusercontent.com/sammimk830/custom_geoip/release/quantumultx/myapple.list, tag=Apple-ip, force-policy=direct, enabled=true
https://raw.githubusercontent.com/sammimk830/custom_geoip/release/quantumultx/hgc.list, tag=HGC-ip, force-policy=proxy, enabled=true
```

Use distinct tags for domain and IP resources. Set `force-policy` to the intended policy or group. Without an override, mydirect, mylan, myapple, cn and mycn use direct. All other categories use proxy.

The converter preserves the order and values of the generated Surge lists, including their wildcard approximations and exclusions. Each release also includes `<category>.qx.list` assets with the same bytes to avoid collisions with Surge. The release branch checksums cover `quantumultx/<category>.list`.
