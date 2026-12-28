# NFT2FWBuilder

**Import existing nftables rulesets into [fwbuilder](https://github.com/haubentaucher/fwbuilder) without rebuilding everything by hand.**

NFT2FWBuilder is a Qt5 desktop application that reads an nftables ruleset
(`nft list ruleset` output or an `/etc/nftables.conf` style file), shows what
it found, lets you complete whatever information the ruleset cannot provide,
and writes a fwbuilder `.fwb` data file.

The generated file targets the **nftables backend** of the
[haubentaucher/fwbuilder](https://github.com/haubentaucher/fwbuilder) fork
(branches `nftables` / `nftables-mangle` / `policy-based-routing`), so the
imported firewall object compiles directly back to nftables from within
fwbuilder.

## Why the GUI?

An nft ruleset alone is not enough to build a valid fwbuilder object:

* fwbuilder requires an IPv4 address (or dynamic/unnumbered/bridge-port
  flags) for every interface referenced by `iifname`/`oifname`.
* Named nft sets (`@blacklist`) carry no address information in the ruleset,
  so the corresponding fwbuilder objects must be completed manually.
* The firewall object itself needs a name, host OS and security levels.

NFT2FWBuilder lists all of these gaps in an **Issues** tab. Double-click an
issue to open the matching editor (interface or object), fix it, then export.

## Features (v0.1)

* Parses flat (`add rule ip filter input ...`) and plain
  (`table ip filter { chain input { ... } }`) nftables syntax
* filter, NAT and mangle tables
  * filter: accept / drop / reject, source/destination CIDR (incl. `!`
    negation and `{ a, b }` lists), tcp/udp ports and port ranges, icmp,
    iifname/oifname, logging, custom chains (imported as named rulesets)
  * NAT: `snat to`, `dnat to` (incl. port redirect), `masquerade`
  * mangle: `meta mark set` / `ct mark set` (exported as fwbuilder rule
    options `ipt_mark` / `ipt_mark_connections` on a `Mangle` ruleset) and
    `meta mark <n>` matches (exported as TagService objects), matching the
    mark model of the nftables backend
* Unparsable tokens are kept visible per rule instead of silently dropped
* Issues tab, interface editor and object editor for missing information
* Exports a `.fwb` file (`FWObjectDatabase` version 24) containing the
  Standard library stubs, the imported objects and services, and one
  `nftables`-platform firewall object. The standard objects (`sysid0`
  `AnyNetwork`, `sysid1` `AnyIPService`, `sysid2` `AnyInterval`) match the
  fork's `objects_init.xml` exactly, so opening the file in a session that
  already has the standard library loaded does not raise conflict dialogs

## Building

### Debian 13

```sh
sudo apt install build-essential qtbase5-dev qtbase5-dev-tools
qmake NFT2FWBuilder.pro
make -j"$(nproc)"
./NFT2FWBuilder
```

### macOS 15+ (MacPorts)

```sh
sudo port install qt5-qtbase
export PATH="/opt/local/libexec/qt5/bin:$PATH"
qmake NFT2FWBuilder.pro
make -j"$(sysctl -n hw.ncpu)"
open NFT2FWBuilder.app
```

## Tests

A headless import/export test parses `examples/example-ruleset.nft` and
checks the resulting XML:

```sh
qmake tests/test.pro -o Makefile.test
make -f Makefile.test
QT_QPA_PLATFORM=offscreen ./nft2fwbtest
```

CI runs this on Debian 13 (container) and macOS 15 on every push.

## Usage

1. Save your sources: `nft list ruleset > myfw.nft`, `ip a > ip-a.txt`,
   `ip route > ip-route.txt`
2. File > Import... and enter the three file names (only the ruleset is
   required; the other two fill in interface addresses and the routing
   table). Each field has a browse button.
3. Work through the Issues tab (interface addresses, named sets). In the
   Interfaces tab, tick the interfaces that belong to the firewall - the
   `ip a` output usually lists more interfaces (loopback, unused NICs,
   tunnels) than the ruleset references.
4. Optionally adjust firewall properties
5. File > Export fwbuilder file...
6. In fwbuilder: open the exported `.fwb`, check the object tree and compile

## Limitations / roadmap

* nft named sets are imported as placeholder network objects to be completed
* `ip a` output fills interface addresses, netmasks and kinds; `ip route`
  output is exported as fwbuilder Routing rules (connected routes get an
  empty gateway). Interfaces unticked in the Interfaces tab are not
  exported.
* `jump`/`goto` to user-defined chains is exported as fwbuilder Branch action
  with a matching named ruleset
* chains produced by fwbuilder's own nftables compiler are folded back into
  plain rules during import: logging chains (`RULE_*`, `In_RULE_*`,
  `Out_RULE_*`) become rules with logging, `Cid*` object-expansion chains are
  inlined into multi-object rules, leftover dead compiler chains are dropped,
  and upper-case hook chains (`INPUT`, `FORWARD`, ...) are normalized
* one fwbuilder policy rule appears in the compiled ruleset as several nft
  rules (INPUT / FORWARD / OUTPUT, depending on direction, interface and
  whether the firewall itself is an endpoint; "Any" addresses are replaced
  by the firewall's own address). The importer folds these copies back into
  one rule and reconstructs the direction (Inbound/Outbound/Both) and the
  interface. For best results, import `ip a` output together with the
  ruleset: without interface addresses only exactly-identical copies are
  merged. Rules that differ only in their addresses (multi-object expansion)
  are merged into one multi-object rule, and rules that export identically
  are deduplicated. Merged rules carry a "merged from N chain copies" note
  in the rule details.
* `ct state` matches are parsed and shown in the rule details but not yet
  exported to the fwbuilder rule
* IPv6 (`ip6`, `inet` mixed families) is parsed but exported as IPv4 objects
* `limit`/rate and `fib` expressions are ignored for now
* mark copies (`meta mark set ct mark`) are flagged as unsupported
* no-op NAT chains built from bare `return` lines are folded and flagged
* chains with `policy` default verdict are imported without the default policy

## License

GPL-2.0-or-later, matching fwbuilder. See the SPDX headers in each source
file.
