/*
 * NFT2FWBuilder - headless import/export test (CI + QtTest-free)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <QCoreApplication>
#include <QFile>
#include <QDebug>
#include <QRegularExpression>
#include <QSet>

#include "../src/NftParser.h"
#include "../src/IpConfigParser.h"
#include "../src/FwbExporter.h"

static int failures = 0;

static void check(bool cond, const QString &what)
{
    if (!cond) {
        qWarning() << "FAIL:" << what;
        ++failures;
    } else {
        qDebug() << "ok:" << what;
    }
}

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);

    QFile f(":/example.nft");
    QString text;
    if (f.open(QIODevice::ReadOnly | QIODevice::Text)) {
        text = QString::fromUtf8(f.readAll());
    } else {
        QString path = qEnvironmentVariable("NFT2FWB_EXAMPLE");
        if (path.isEmpty())
            path = "examples/example-ruleset.nft";
        QFile g(path);
        if (!g.open(QIODevice::ReadOnly | QIODevice::Text)) {
            qWarning() << "cannot open example ruleset at" << path;
            return 2;
        }
        text = QString::fromUtf8(g.readAll());
    }

    Model m;
    QStringList errors;

    // "ip a" first: the chain-copy merge needs the firewall's own
    // interface addresses to undo the compiler's substitutions
    {
        QFile ipa("examples/ip-a.txt");
        if (!ipa.open(QIODevice::ReadOnly | QIODevice::Text))
            qWarning() << "cannot open examples/ip-a.txt";
        else {
            const QString ipText = QString::fromUtf8(ipa.readAll());
            const int nAddr = IpConfigParser().parseAddr(ipText, m, errors);
            check(nAddr >= 5, "ip a addresses parsed");
        }
        QFile ipr("examples/ip-route.txt");
        if (!ipr.open(QIODevice::ReadOnly | QIODevice::Text))
            qWarning() << "cannot open examples/ip-route.txt";
        else {
            const QString rText = QString::fromUtf8(ipr.readAll());
            const int nRoutes = IpConfigParser().parseRoutes(rText, m, errors);
            check(nRoutes == 7, "ip route entries parsed");
        }
        bool eth1Addr = false, tunKind = false, loSec = false;
        for (const IfaceInfo &i : m.ifaces) {
            if (i.name == "eth1" && i.address == "192.168.10.1" &&
                i.netmask == "255.255.255.0")
                eth1Addr = true;
            if (i.name == "tun0" && i.kind == "tunnel" && i.unnumbered)
                tunKind = true;
            if (i.name == "lo" && i.securityLevel == 100)
                loSec = true;
        }
        check(eth1Addr, "eth1 address/netmask from ip a");
        check(tunKind, "tun0 detected as tunnel (unnumbered)");
        check(loSec, "loopback security level 100");
        // deselect tun0: it must not be exported
        for (IfaceInfo &i : m.ifaces)
            if (i.name == "tun0")
                i.selected = false;
    }

    int n = NftParser().parse(text, m, errors);
    check(n > 0, "parsed at least one rule");
    check(m.rules.size() == n, "rule count matches");

    // specific expectations from the example ruleset
    int found = 0;
    for (const NftRule &r : m.rules) {
        if (r.chain == "input" && r.proto == "tcp" && r.dports.contains("22") &&
            r.action == "accept")
            ++found;
        if (r.chain == "prerouting" && r.table == "nat" && r.action == "dnat" &&
            r.dnatTo.startsWith("192.168.10.20"))
            ++found;
        if (r.chain == "postrouting" && r.table == "nat" && r.action == "masquerade")
            ++found;
        if (r.table == "mangle" && r.action == "mark" && r.markSet == 7)
            ++found;
        if (r.markMatch == 42)
            ++found;
        if (r.action == "jump" && r.jumpTarget == "MAILCHAIN")
            ++found;
        if (!r.ctStates.isEmpty() && r.ctStates.contains("established") &&
            r.ctStates.contains("related"))
            ++found;
    }
    check(found >= 7, "expected rules recognized (got " + QString::number(found) + ")");

    // interfaces detected
    bool lo = false, eth1 = false;
    for (const IfaceInfo &i : m.ifaces) {
        if (i.name == "lo") lo = true;
        if (i.name == "eth1") eth1 = true;
    }
    check(lo, "interface lo detected");
    check(eth1, "interface eth1 detected");


    // fwbuilder chain copies must merge back into one rule
    {
        int httpCopies = 0, globalCopies = 0, onlyIn = 0, onlyOut = 0;
        bool httpMerged = false, globalMerged = false, separateKept = false;
        for (const NftRule &r : m.rules) {
            if (r.comment == "http to fw") {
                ++httpCopies;
                httpMerged = r.direction == "Both" &&
                             r.srcAddrs == QStringList{"192.168.10.0/24"} &&
                             r.dstAddrs == QStringList{"192.168.10.0/24"} &&
                             r.iifname == "eth1" &&
                             r.dstAddrs.contains("192.168.10.1") == false;
            }
            if (r.comment == "global rule") {
                ++globalCopies;
                globalMerged = r.direction == "Both" &&
                               r.srcAddrs.isEmpty() && r.dstAddrs.isEmpty();
            }
            if (r.comment == "only input" && r.direction.isEmpty())
                ++onlyIn;
            if (r.comment == "only output" && r.direction.isEmpty())
                ++onlyOut;
        }
        separateKept = onlyIn == 1 && onlyOut == 1;
        check(httpCopies == 1,
              "3 chain copies of 'http to fw' merged into 1 rule (got " +
                  QString::number(httpCopies) + ")");
        check(httpMerged, "merged rule reconstructed (fw addr dropped, net kept)");
        check(globalCopies == 1,
              "2 chain copies of 'global rule' merged into 1 (got " +
                  QString::number(globalCopies) + ")");
        check(globalMerged, "global merged rule is direction Both, any addresses");
        check(separateKept, "rules in a single chain are not merged");
    }

    // address variants merge into one multi-object rule; exact duplicates
    // collapse
    {
        int cdn = 0, dup = 0;
        bool cdnMulti = false;
        for (const NftRule &r : m.rules) {
            if (r.comment == "cdn") {
                ++cdn;
                cdnMulti = r.dstAddrs.contains("10.20.30.1") &&
                           r.dstAddrs.contains("10.20.30.2");
            }
            if (r.comment == "exact dup")
                ++dup;
        }
        check(cdn == 1 && cdnMulti,
              "address variants merged into one rule with both dsts (got " +
                  QString::number(cdn) + ")");
        check(dup == 1, "exact duplicate rule collapsed (got " +
                  QString::number(dup) + ")");
    }

    // fwbuilder branch chains must be resolved into plain rules
    {
        bool logResolved = false, cidResolved = false, orphanChainLeft = false,
             upperNormalized = false;
        for (const NftRule &r : m.rules) {
            // "tcp dport 993 jump RULE_42" -> accept + log, same rule
            if (r.chain == "input" && r.proto == "tcp" &&
                r.dports.contains("993") && r.action == "accept" && r.log)
                logResolved = true;
            // "tcp dport 443 jump Cid..." -> dst addresses inlined, log + accept
            if (r.chain == "forward" && r.proto == "tcp" &&
                r.dports.contains("443") && r.action == "accept" && r.log &&
                r.dstAddrs.contains("158.247.7.204") &&
                r.dstAddrs.contains("158.247.7.205"))
                cidResolved = true;
            // compiler chains must disappear entirely
            if (r.chain == "RULE_42" || r.chain == "In_RULE_13" ||
                r.chain.startsWith("Cid"))
                orphanChainLeft = true;
            // upper-case hook chains are normalized to the standard chain
            if (r.chain == "input" && r.srcAddrs.contains("192.168.8.0/24"))
                upperNormalized = true;
            for (const QString &u : r.unknownTokens)
                if (u.contains("no verdict"))
                    orphanChainLeft = true;
        }
        check(logResolved, "jump to logging chain resolved into log rule");
        check(cidResolved, "Cid expansion chain inlined into calling rule");
        check(!orphanChainLeft, "no compiler chains or 'no verdict' warnings left");
        check(upperNormalized, "upper-case hook chain normalized");
    }

    // export produces well-formed output
    FwbExporter ex;
    QString xml = ex.exportFwb(m);
    check(xml.contains("<FWObjectDatabase"), "export has FWObjectDatabase root");
    check(xml.contains("<AnyNetwork id=\"sysid0\""),
          "standard 'Any' is AnyNetwork, matching the fork's standard library");
    check(!xml.contains("stdid"),
          "no stdid* placeholder groups (they collide with the fork's standard IDs)");
    check(xml.contains("platform=\"nftables\""), "firewall platform nftables");
    check(xml.contains("host_OS=\"openwrt\""),
          "host_OS is a supported_os of the nftables platform (linux24/linux317/openwrt)");
    check(xml.contains("name=\"use_nftables_atomic\">True"),
          "use_nftables_atomic=True (native nft driver is always atomic)");
    check(xml.contains("name=\"Mangle\""), "mangle ruleset exported");
    check(xml.contains("tagcode=\"42\"") || xml.contains("name=\"mark 42\""),
          "tag service for mark 42");
    check(xml.contains("ipt_mark"), "mark set option present");
    check(xml.contains("<PolicyRule"), "policy rules present");
    check(xml.contains("<NATRule"), "NAT rules present");
    check(xml.contains("action=\"Branch\"") && xml.contains("branch_name"),
          "jump exported as Branch action");
    check(xml.contains("start_address=") && xml.contains("192.168.10.100"),
          "address range exported");
    check(xml.contains("<RoutingRule"), "routing rules exported");
    check(xml.contains("comment=\"ip route: default via 203.0.113.254 dev eth0\""),
          "default route exported with original line as comment");
    check(!xml.contains("10.99.0.2"), "deselected interface tun0 not exported");
    check(xml.contains("<RItf neg=\"False\">"), "routing rule interface element");
    check(xml.contains("<ObjectRef ref=\"sysid0\"/>\n          </Itf>") ||
          !xml.contains("<Itf neg=\"False\"/>"),
          "policy Itf never empty: 'Any' is a sysid0 reference (GUI-style)");
    check(xml.contains("name=\"tcp ssh\""), "dport 22 service named by IANA port (tcp ssh)");
    check(xml.contains("name=\"tcp https\""), "dport 443 service named tcp https");
    check(xml.contains("name=\"udp domain\""), "udp dport 53 service named udp domain");
    check(xml.contains("src_range_start=\"0\" src_range_end=\"0\""),
          "unspecified source port range stays 0-0 for dport rules");
    check(xml.contains("(TEST-NET-3)"),
          "special-use IPv4 hosts are named per the IPv4 special-use list (203.0.113.x -> TEST-NET-3)");
    check(xml.contains("<Src neg=\"False\">\n          <ObjectRef ref=\"sysid0\"/>"),
          "ip saddr 0.0.0.0/0 exported as Any (sysid0), not as a literal address");
    check(xml.contains("name=\"0.0.0.0 (This network)\""),
          "bare ip saddr 0.0.0.0 stays a /32 host (DHCP), not widened to Any");
    check(xml.count("address=\"0.0.0.0\" netmask=\"0.0.0.0\"") == 1,
          "0.0.0.0/0 appears only as AnyNetwork itself; no literal 0.0.0.0/0 object");
    check(xml.contains("comment=\"ip route: 0.0.0.0/0 via 198.51.100.1 dev eth1\""),
          "default route written as 0.0.0.0/0 parsed");
    check(xml.contains("<RDst neg=\"False\">\n            <ObjectRef ref=\"sysid0\"/>"),
          "0.0.0.0/0 route exported with Any (sysid0) as destination");
    check(xml.contains("<Network ") && xml.contains("name=\"192.168.10.0/24\"") &&
          xml.contains("address=\"192.168.10.0\" netmask=\"255.255.255.0\""),
          "subnets exported as <Network> with CIDR name (192.168.10.0/24)");
    check(!QRegularExpression("<IPv4 [^>]*netmask=\"(?!255\\.255\\.255\\.255\\\")")
              .match(xml).hasMatch(),
          "no subnet serialized as <IPv4> (hosts are always /32)");
    check(QRegularExpression("<IPv4 [^>]*name=\"203\\.0\\.113\\.7 \\(TEST-NET-3\\)\"")
              .match(xml).hasMatch(),
          "hosts stay <IPv4> (203.0.113.7 as TEST-NET-3 host)");
    {
        // rules with the same comment must end up adjacent (stable grouping)
        QRegularExpression cmtRe("comment=\"same comment\"");
        auto cit = cmtRe.globalMatch(xml);
        QList<int> hits;
        while (cit.hasNext()) hits << cit.next().capturedStart();
        check(hits.size() == 2, "both 'same comment' rules exported");
        if (hits.size() == 2) {
            const QString between = xml.mid(hits[0], hits[1] - hits[0]);
            check(between.count("</PolicyRule>") == 1,
                  "rules with identical comment are adjacent (grouped)");
        }
    }

    // critical: every referenced id must be defined in the document
    {
        QRegularExpression refRe("ref=\"([^\"]+)\"");
        QRegularExpression idRe("\\bid=\"([^\"]+)\"");
        QSet<QString> ids;
        auto idIt = idRe.globalMatch(xml);
        while (idIt.hasNext()) ids << idIt.next().captured(1);
        QStringList dangling;
        auto refIt = refRe.globalMatch(xml);
        while (refIt.hasNext()) {
            const QString r = refIt.next().captured(1);
            if (!ids.contains(r) && !dangling.contains(r))
                dangling << r;
        }
        check(dangling.isEmpty(),
              "no dangling references (found: " + dangling.join(", ") + ")");
    }

    // write output for inspection
    QFile out("test-output.fwb");
    if (out.open(QIODevice::WriteOnly | QIODevice::Text))
        out.write(xml.toUtf8());
    qDebug() << "rules:" << n << "issues:" << m.issues().size();
    for (const QString &s : m.issues())
        qDebug() << "issue:" << s;

    if (failures == 0)
        qDebug() << "ALL TESTS PASSED";
    return failures == 0 ? 0 : 1;
}
