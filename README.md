Copyright (c) 2026 mnheia

# bind-tools
Shell utilities for BIND DNS administration, blocklists, DNSSEC signing, TLSA/DANE records and SOA serial maintenance.

## Scripts

### dns_block_list.sh

Downloads and combines public DNS blocklists, normalizes and deduplicates domain names, applies local allow/deny lists and updates BIND after successful validation.

Two blocking modes are supported:

- **Legacy:** generates individual authoritative zones using a shared sinkhole zone file.
- **RPZ (Response Policy Zone):** combines blocked domains into a single policy zone, reducing memory consumption and configuration reload overhead.

Both modes block listed domains and their subdomains, subject to allowlist exclusions.

#### Configuration

Select the desired mode by editing the following settings inside the script:

```python
BLOCK_MODE = 'legacy'
RPZ_VIEW = ''
```

For RPZ, set `BLOCK_MODE` to `rpz` and `RPZ_VIEW` to the name of the recursive BIND view containing the generated configuration include.

Legacy remains the default for compatibility with existing installations.

#### Blocklist sources

| Source | Format |
|---|---|
| [SomeoneWhoCares](https://someonewhocares.org/hosts/) | Hosts |
| [AdAway](https://adaway.org/) | Hosts |
| [Peter Lowe's Blocklist](https://pgl.yoyo.org/adservers/) | Hosts |
| [URLhaus](https://urlhaus.abuse.ch/) | Hosts |
| [SI-CERT](https://www.cert.si/informacije-za-zascito-sistemov/) | Domains |
| [CERT Polska](https://hole.cert.pl/) | Domains |

Individual sources can be disabled using `DISABLE_SOURCES` or replaced using a custom JSON configuration specified by `SOURCES_FILE`. The built-in source IDs and configuration fields are defined in the script. Feed contents are downloaded at runtime and remain subject to their respective upstream terms and licenses.

#### Default files

```text
/etc/bind/named.conf.blocked
/etc/bind/blocked.zone
/etc/bind/dns-block-list.rpz.zone
/etc/bind/dns-block-allowlist.txt
/etc/bind/dns-block-denylist.txt
/var/cache/dns-block-list/
/var/log/dns_block_list.log
```

#### Usage

Preview an update without modifying the BIND configuration:

```bash
sudo bash ./dns_block_list.sh --dry-run
```

Review the candidate and `/var/cache/dns-block-list/status.json` before applying an update:

```bash
sudo bash ./dns_block_list.sh
```

The dry run updates the download cache and log but does not reload BIND. If the first update or a later source expansion exceeds the growth limit, review the candidate and use `--allow-growth` explicitly for that run only.

When switching between Legacy and RPZ, review the candidate configuration first:

```bash
sudo bash ./dns_block_list.sh --dry-run --allow-mode-change
sudo bash ./dns_block_list.sh --allow-mode-change
```

For a return to Legacy, set `BLOCK_MODE = 'legacy'`, retain the correct `RPZ_VIEW` for rollback verification, preserve the shared sinkhole zone and ensure sufficient memory is available.

The mode-change option is intended for migration only and should not be included in scheduled executions.

#### RPZ configuration

The generated configuration must be included inside exactly one named recursive BIND view. See `examples/named.conf.views`. The verification query must reach that view from localhost (or the configured `RPZ_TEST_SERVER`).

The external authoritative view should remain non-recursive and must not include the generated blocklist configuration.

RPZ returns `0.0.0.0` for blocked A queries and NODATA for other record types. Response policy rewriting applies to blocked DNSSEC queries without disabling DNSSEC validation for unaffected domains. RPZ applies to recursive queries and is not identical to authoritative sinkhole zones.

Existing response policies require a separate configuration review before enabling RPZ.

#### Safety and reliability

- Parallel HTTPS downloads.
- Per-source caching with a default maximum age of 72 hours.
- Validation of downloaded data and generated BIND configuration.
- Protection against unexpected blocklist growth or reduction.
- Automatic backups and rollback attempts on failure.
- Verification that BIND reload operations have completed.
- Verification of the active RPZ serial and policy response.
- Targeted RPZ zone reloads when the configuration remains unchanged.
- No reload when the blocklist remains unchanged.
- No automatic BIND restart.

The existing configuration is retained if a candidate cannot be safely published. A failed or unverified live rollback requires manual intervention. An update using cached sources may return a nonzero exit status even if the configuration was successfully applied.

#### Performance

RPZ significantly reduces the overhead associated with maintaining large numbers of individual DNS zones.

Example measurements using BIND 9.20.24 on ARM64 Linux:

| Metric | Legacy | RPZ |
|---|---:|---:|
| Blocked domains | ~154,300 | ~154,300 |
| Total DNS zones | ~154,400 | 131 |
| Memory usage, server A | 1,848 MiB | 497 MiB |
| Memory usage, server B | 1,910 MiB | 340 MiB |

Measured memory reduction: approximately 73–82%.

Actual memory consumption depends on the BIND version, configuration, workload and blocklist size.

#### Requirements

- Bash
- Python 3.9 or newer (standard library only)
- BIND 9 utilities
- `dig` (for RPZ verification)
- `systemctl`

All existing configuration paths can be overridden using environment variables.

### BIND configuration examples
The `examples/` directory contains the minimal BIND wiring used by the block-list script:

- `named.conf.blocked.include` shows how to include the generated Legacy or RPZ configuration from BIND configuration.
- `blocked.zone` is a shared sinkhole zone file used by every generated blocked-domain zone.
- `dns-block-allowlist.txt` and `dns-block-denylist.txt` show the optional local override files.
- `example.com.zone` shows a more complete unsigned authoritative zone with NS, A, MX, SPF, DMARC, CAA and the TLSA include used by `update_tlsa.sh`.
- `TLSAexample.com.key` is an empty placeholder showing the include file managed by `update_tlsa.sh`.
- `named.conf.zone` shows BIND serving the `.signed` file generated by `update_rrsig.sh`.
- `named.conf.views` shows a split-DNS setup where the generated blocklist configuration is loaded only in an internal recursive view while the external authoritative view remains non-recursive.

A typical installation copies `blocked.zone` to `/etc/bind/blocked.zone`, creates the generated `/etc/bind/named.conf.blocked`, and adds the include line to `named.conf.local` or another file already loaded by BIND. When BIND views are used, include `named.conf.blocked` only inside the recursive/internal view that should receive filtering; see `examples/named.conf.views`. RPZ requires a named recursive view. Keep the shared sinkhole zone for Legacy mode and possible rollback.

The source feeds are downloaded at runtime and remain subject to their respective upstream terms and licenses.

### update_zone_serial.sh
Updates the SOA serial in one or more zone files. The new serial is the greater of the existing serial plus one or the current `YYYYMMDD01` value.

```bash
./update_zone_serial.sh /etc/bind/zones/example.com
```

### update_rrsig.sh
Updates a zone serial, validates the unsigned zone, signs it with `dnssec-signzone`, validates the signed zone and reloads BIND after all requested zones are processed.

It expects a directory layout like:

```text
/etc/bind/zones/external/example.com/example.com
```

Run it with zone names:

```bash
sudo ./update_rrsig.sh example.com example.net
```

Override `DNS_ROOT`, `BIND_CONF`, `BIND_GROUP` or `VALID_DAYS` when required.

### update_tlsa.sh
Generates TLSA records for one or more `hostname:port` endpoints, automatically finds the matching local zone by walking DNS suffixes, installs a per-zone TLSA include file, validates the zone and then calls `update_rrsig.sh` for the affected zones.

```bash
sudo ./update_tlsa.sh mail.example.com:25 cloud.example.com:443
```

The script uses the `tlsa` command with DANE-EE usage 3, selector 1 and SHA-256 matching. `--insecure` is intentional when retrieving the endpoint certificate because TLSA generation must not depend on normal PKIX trust validation.

## Requirements
Depending on the script:

- BIND 9 tools: `named-checkconf`, `named-checkzone`, `rndc`, `dnssec-signzone`
- Python 3.9 or newer (for dns_block_list.sh)
- `dig` (for RPZ verification)
- `openssl`
- `wget`
- `flock`
- `systemctl`
- `tlsa` from a compatible TLSA/DANE utility package
- standard GNU/Linux utilities

DNSSEC signing assumes the appropriate DNSSEC key material already exists in the zone directory.

TLSA generation assumes the zone file already includes the generated `TLSA<zone>.key` file, or otherwise loads it in your BIND configuration.

## Safety
These tools validate candidate zone/configuration data before reloading BIND and create backups where appropriate. They still modify production DNS files, so review the configured paths and test on your own zone layout first.

## Bugs
Please report bugs or feature requests through the web interface at https://github.com/mnheia/bind-tools/issues
