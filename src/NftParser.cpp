/*
 * NFT2FWBuilder - NftParser.cpp
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "NftParser.h"

#include <QSet>

static QStringList splitTokens(const QString &s)
{
    QStringList out;
    QString cur;
    bool inQuote = false, inBrace = false, haveTok = false;
    for (QChar c : s) {
        if (c == '"') { inQuote = !inQuote; continue; }
        if (!inQuote && c == ';') continue;         // statement separators
        if (!inQuote && c == '{') { inBrace = true; cur += c; haveTok = true; continue; }
        if (!inQuote && c == '}') { inBrace = false; cur += c; haveTok = true; continue; }
        if (!inQuote && c == ',') {                  // separators (sets, state lists)
            if (!inBrace && haveTok) { out << cur; cur.clear(); haveTok = false; }
            continue;
        }
        if (!inQuote && !inBrace && c.isSpace()) {
            if (haveTok) { out << cur; cur.clear(); haveTok = false; }
            continue;
        }
        cur += c;
        haveTok = true;
    }
    if (haveTok)
        out << cur;
    return out;
}

// "comment <free text>" is usually the last element of a rule
static QString extractComment(QStringList &tokens)
{
    for (int i = 0; i < tokens.size(); ++i) {
        if (tokens[i] == "comment") {
            QString c = tokens.mid(i + 1).join(" ");
            while (i < tokens.size())
                tokens.removeAt(i);
            return c;
        }
    }
    return QString();
}

// parse "{ 192.0.2.1, 192.0.2.2 }" or single item; returns list
static QStringList parseList(const QString &token, const QStringList &tokens,
                             int &idx)
{
    QStringList out;
    if (token == "{") {
        ++idx;
        while (idx < tokens.size() && tokens[idx] != "}")
            out << tokens[idx++];
        ++idx; // skip '}'
    } else {
        out << token;
        ++idx;
    }
    return out;
}

int NftParser::parse(const QString &text, Model &model, QStringList &errors)
{
    int rules = 0;
    QString curTable, curChain;
    int pos = 0;

    const QStringList lines = text.split('\n');
    for (QString raw : lines) {
        // strip full-line comments
        int hash = raw.indexOf('#');
        if (hash >= 0 && !raw.contains('"'))
            raw = raw.left(hash);
        raw = raw.trimmed();
        if (raw.isEmpty())
            continue;
        if (raw.startsWith("#"))
            continue;

        if (raw.startsWith("table") && raw.contains('{')) {
            QStringList toks = splitTokens(raw);
            // "table ip filter {" or "table filter {"
            if (toks.size() >= 3) {
                if (toks[1] == "ip" || toks[1] == "inet")
                    curTable = toks[2];
                else
                    curTable = toks[1];
            }
            continue;
        }
        if (raw.startsWith("chain") && raw.contains('{')) {
            QStringList toks = splitTokens(raw);
            if (toks.size() >= 2)
                curChain = toks[1].split('{').first();
            continue;
        }
        if (raw == "}")
            continue;

        // "add table ip filter" / "add chain ..." / "flush ..." -> skip
        // structural lines that carry no rules -> skip
        if (raw.startsWith("add table") || raw.startsWith("add chain") ||
            raw.startsWith("add set") || raw.startsWith("flush") ||
            raw.startsWith("delete") || raw.startsWith("destroy") ||
            raw.startsWith("set ") || raw.startsWith("define") ||
            raw.startsWith("list") || raw.startsWith("rename") ||
            raw.startsWith("monitor") || raw.startsWith("describe") ||
            raw.startsWith("import") || raw.startsWith("export") ||
            raw.startsWith("table") || raw.startsWith("type") ||
            raw.startsWith("hook"))
            continue;

        QString table = curTable, chain = curChain;

        if (raw.startsWith("add rule") || raw.startsWith("nft add rule")) {
            // "add rule ip filter input ..." / "add rule inet nat prerouting ..."
            QStringList toks = splitTokens(raw);
            int i = 0;
            while (i < toks.size() && toks[i] != "add")
                ++i;
            // toks[i]=="add", toks[i+1]=="rule"
            i += 2;
            if (i < toks.size() && (toks[i] == "ip" || toks[i] == "inet" ||
                                    toks[i] == "ip6")) {
                ++i;
                if (i < toks.size()) {
                    table = toks[i++];
                }
            }
            if (i < toks.size())
                chain = toks[i++];
            QString rest;
            for (int k = i; k < toks.size(); ++k)
                rest += toks[k] + " ";
            parseRuleLine(rest.trimmed(), table, chain, pos, model, errors);
            ++rules;
            continue;
        }

        // plain rule inside "chain input { ... }"
        if (!curChain.isEmpty()) {
            if (raw.startsWith("type ") || raw.startsWith("policy ") ||
                raw.startsWith("priority"))
                continue;
            parseRuleLine(raw, curTable, curChain, pos, model, errors);
            ++rules;
            continue;
        }

        errors << QString("Ignored line: %1").arg(raw.left(120));
    }
    // Merge "log-only" rules with the bare verdict rule that follows in the
    // same chain. fwbuilder's own nftables compiler emits branch chains as
    //      counter ... log prefix "RULE 10 ACCEPT" level info
    //      counter ... accept
    // which is ONE fwbuilder rule with logging enabled, not two rules.
    static const QString noVerdict = "no verdict (assumed drop)";
    for (int i = 0; i + 1 < model.rules.size(); ++i) {
        NftRule &a = model.rules[i];
        const NftRule &b = model.rules[i + 1];
        bool aLogOnly = a.unknownTokens.contains(noVerdict);
        bool bBareVerdict = (b.action == "accept" || b.action == "drop") &&
                            b.srcAddrs.isEmpty() && b.dstAddrs.isEmpty() &&
                            b.proto.isEmpty() && b.dports.isEmpty() &&
                            b.sports.isEmpty() && b.iifname.isEmpty() &&
                            b.oifname.isEmpty() && b.markMatch < 0 &&
                            b.markSet < 0 && !b.log && b.jumpTarget.isEmpty();
        if (aLogOnly && a.table == b.table && a.chain == b.chain && bBareVerdict) {
            a.action = b.action;
            a.log = true;
            a.unknownTokens.removeAll(noVerdict);
            if (a.comment.isEmpty())
                a.comment = b.comment;
            model.rules.removeAt(i + 1);
            --rules;
        }
    }

    return rules;
}

void NftParser::parseRuleLine(const QString &line, const QString &table,
                              const QString &chain, int &pos, Model &model,
                              QStringList &errors)
{
    Q_UNUSED(errors)
    NftRule r;
    r.table = table.isEmpty() ? "filter" : table;
    r.chain = chain;
    r.raw = line;
    r.position = pos++;

    QStringList toks = splitTokens(line);
    r.comment = extractComment(toks);
    r.parsed = true;

    int i = 0;
    while (i < toks.size()) {
        const QString t = toks[i];

        if (t == "ip" && i + 2 < toks.size() &&
            (toks[i+1] == "saddr" || toks[i+1] == "daddr")) {
            bool src = (toks[i+1] == "saddr");
            i += 2;
            bool neg = false;
            if (i < toks.size() && (toks[i] == "!" || toks[i] == "!=")) { neg = true; ++i; }
            int j = i;
            QStringList items = parseList(toks.value(i), toks, j);
            i = j;
            if (src) { r.srcAddrs = items; r.negSrc = neg; }
            else     { r.dstAddrs = items; r.negDst = neg; }
            continue;
        }
        if (t == "ip" && i + 2 < toks.size() && toks[i+1] == "protocol") {
            r.proto = toks[i+2];
            i += 3;
            continue;
        }
        if ((t == "tcp" || t == "udp") && i + 3 < toks.size() &&
            (toks[i+1] == "sport" || toks[i+1] == "dport")) {
            r.proto = t;
            bool d = (toks[i+1] == "dport");
            i += 2;
            bool neg = false;
            if (i < toks.size() && (toks[i] == "!" || toks[i] == "!=")) { neg = true; ++i; }
            int j = i;
            QStringList items = parseList(toks.value(i), toks, j);
            i = j;
            QStringList &dst = d ? r.dports : r.sports;
            dst.clear();
            for (QString p : items)
                dst << p.replace('-', ':');
            if (neg) {
                if (d) r.negDst = true; // approximated; service negation tracked
            }
            continue;
        }
        if (t == "icmp" && i + 2 < toks.size() && toks[i+1] == "type") {
            r.proto = "icmp";
            r.icmpType = toks[i+2];
            i += 3;
            continue;
        }
        if (t == "iifname" || t == "iif" || t == "oifname" || t == "oif") {
            if (i + 1 >= toks.size()) { r.unknownTokens << t; ++i; continue; }
            const QString ifn = toks[i+1];
            if (t == "iifname" || t == "iif") r.iifname = ifn;
            else                            r.oifname = ifn;
            model.iface(ifn);
            i += 2;
            continue;
        }
        if (t == "ct" && i + 2 < toks.size() && toks[i+1] == "state") {
            // consume the state list: ct state { new, established } or
            // ct state established,related  (also "ct state new" single)
            i += 2;
            while (i < toks.size()) {
                static const QSet<QString> known = {
                    "new", "established", "related", "invalid", "untracked",
                    "tracked", "original", "reply", "dnat", "snat" };
                if (known.contains(toks[i])) { r.ctStates << toks[i]; ++i; continue; }
                if (toks[i] == "{") { ++i; continue; }
                if (toks[i] == "}") { ++i; continue; }
                break;
            }
            continue;
        }
        if (t == "meta" && i + 2 < toks.size() && toks[i+1] == "mark") {
            if (i + 3 < toks.size() && toks[i+2] == "set") {
                bool okNum = false;
                int val = (i + 3 < toks.size()) ? toks[i+3].toInt(&okNum, 0) : 0;
                if (okNum && i + 3 < toks.size()) {
                    r.action = "mark";
                    r.markSet = val;
                    i += 4;
                    continue;
                }
                // "meta mark set ct mark" (mark copy) or expression
                r.unknownTokens << "meta mark set <expression> (not supported)";
                r.parsed = false;
                i += 2;
                while (i < toks.size() && toks[i] != "counter" && toks[i] != "comment" &&
                       toks[i] != "accept" && toks[i] != "drop")
                    ++i;
                continue;
            }
            bool okM = false;
            int mv = toks[i+2].toInt(&okM, 0);
            r.markMatch = okM ? mv : -1;
            if (!okM) r.unknownTokens << "meta mark <expression>";
            i += 3;
            continue;
        }
        if (t == "ct" && i + 3 < toks.size() && toks[i+1] == "mark" &&
            toks[i+2] == "set") {
            // "ct mark set <num>" or "ct mark set meta mark" (copy)
            if (i + 3 < toks.size() && toks[i+3].toInt(nullptr, 0) == 0 &&
                toks[i+3] != "0" && toks[i+3] != "0x0") {
                r.unknownTokens << "ct mark set <expression> (not supported)";
                r.parsed = false;
                i += 4;
                continue;
            }
            r.markConn = true;
            i += 4;
            continue;
        }
        if (t == "counter") {
            // forms: counter | counter packets N bytes M
            ++i;
            if (i < toks.size() && toks[i] == "packets") {
                i += 2;                 // skip "packets N"
                if (i < toks.size() && toks[i] == "bytes")
                    i += 2;             // skip "bytes M"
            }
            continue;
        }
        if (t == "log") {
            r.log = true;
            ++i;
            while (i < toks.size()) {
                const QString &n = toks[i];
                if (n == "level" || n == "limit") { ++i; ++i; continue; }
                if (n == "flags") { ++i; ++i; continue; }
                if (n == "prefix") {
                    // consume free-text prefix words until a known keyword
                    ++i;
                    while (i < toks.size()) {
                        const QString &p = toks[i];
                        if (p == "level" || p == "limit" || p == "flags" ||
                            p == "comment" || p == "counter" ||
                            p == "accept" || p == "drop" || p == "reject" ||
                            p == "jump" || p == "return" ||
                            p == "snat" || p == "dnat" || p == "masquerade")
                            break;
                        ++i;
                    }
                    continue;
                }
                break;
            }
            continue;
        }
        if (t == "limit") {
            i += 2;
            if (i < toks.size() && toks[i] == "burst")
                ++i;
            continue;
        }

        // actions
        if (t == "accept" || t == "drop") {
            r.action = t;
            ++i;
            continue;
        }
        if (t == "reject") {
            r.action = "reject";
            ++i;
            if (i < toks.size() && toks[i] == "with") {
                ++i;
                // e.g. "with icmp port-unreachable" or "with tcp reset"
                QString w;
                if (i < toks.size()) w = toks[i++];
                if (i < toks.size() && !w.isEmpty() &&
                    (toks[i] == "port-unreachable" || toks[i] == "admin-prohibited" ||
                     toks[i] == "host-unreachable" || toks[i] == "net-unreachable" ||
                     toks[i] == "prot-unreachable" || toks[i] == "reset"))
                    w += " " + toks[i++];
                r.rejectWith = w;
            }
            continue;
        }
        if (t == "snat" || t == "dnat") {
            r.action = t;
            ++i;
            if (i < toks.size() && toks[i] == "to") {
                ++i;
                if (i < toks.size()) {
                    QString v = toks[i++];
                    if (v.startsWith('{')) {         // "to { a, b }" unsupported
                        r.unknownTokens << "multi-address snat/dnat";
                    } else {
                        if (t == "snat") r.snatTo = v; else r.dnatTo = v;
                    }
                }
                // optional ":port"
                if (i + 1 < toks.size() && toks[i] == ":" ) {
                    ++i;
                    if (t == "snat") r.snatTo += ":" + toks[i++];
                    else            r.dnatTo += ":" + toks[i++];
                }
            }
            continue;
        }
        if (t == "masquerade") {
            r.action = "masquerade";
            r.masquerade = true;
            ++i;
            continue;
        }
        if (t == "return") {
            r.action = "return";
            ++i;
            continue;
        }
        if ((t == "jump" || t == "goto") && i + 1 < toks.size()) {
            r.action = "jump";
            r.jumpTarget = toks[i+1];
            i += 2;
            continue;
        }
        if (t == "type" || t == "hook") {
            // "chain input { type filter hook input priority 0; }" header
            i += 2;
            continue;
        }

        r.unknownTokens << t;
        ++i;
    }

    if (r.action.isEmpty()) {
        r.action = "drop";       // counters without verdict: treat as drop+counter
        r.unknownTokens << "no verdict (assumed drop)";
    }
    if (r.action == "mark" && r.markSet < 0)
        r.parsed = false;

    model.rules.append(r);
}
