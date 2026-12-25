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

    // log-only rules must be merged with the following bare verdict rule
    {
        bool merged = false, noVerdictLeft = false;
        for (const NftRule &r : m.rules) {
            if (r.chain == "RULE_42" && r.action == "accept" && r.log)
                merged = true;
            for (const QString &u : r.unknownTokens)
                if (u.contains("no verdict"))
                    noVerdictLeft = true;
        }
        check(merged, "log line merged with following accept rule");
        check(!noVerdictLeft, "no 'no verdict' warnings left after merge");
    }

    // export produces well-formed output
    FwbExporter ex;
    QString xml = ex.exportFwb(m);
    check(xml.contains("<FWObjectDatabase"), "export has FWObjectDatabase root");
    check(xml.contains("platform=\"nftables\""), "firewall platform nftables");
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
