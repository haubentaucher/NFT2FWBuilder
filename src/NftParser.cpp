/*
 * NFT2FWBuilder - NftParser.cpp
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "NftParser.h"

#include <QRegularExpression>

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
        if (!inQuote && c == ',' && inBrace) continue; // separators inside sets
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

static bool isIpLiteral(const QString &t)
{
    static QRegularExpression re(
        "^[0-9]{1,3}(\\.[0-9]{1,3}){3}(/[0-9]{1,2})?$");
    return re.match(t).hasMatch();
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
        if ((t == "iifname" || t == "oifname") && i + 1 < toks.size()) {
            const QString ifn = toks[i+1];
            if (t == "iifname") r.iifname = ifn; else r.oifname = ifn;
            model.iface(ifn);
            i += 2;
            continue;
        }
        if (t == "meta" && i + 2 < toks.size() && toks[i+1] == "mark") {
            if (i + 3 < toks.size() && toks[i+2] == "set") {
                r.action = "mark";
                r.markSet = toks[i+3].toInt();
                i += 4;
                continue;
            }
            r.markMatch = toks[i+2].toInt();
            i += 3;
            continue;
        }
        if (t == "ct" && i + 3 < toks.size() && toks[i+1] == "mark" &&
            toks[i+2] == "set") {
            r.markConn = true;
            i += 4;
            continue;
        }
        if (t == "counter") {
            i += 1;
            if (i < toks.size() && toks[i] == "packets")
                ++i; // "counter packets N bytes M" forms
            if (i < toks.size() && toks[i] == "bytes")
                ++i;
            continue;
        }
        if (t == "log") {
            r.log = true;
            // skip log options tokens until next known keyword
            ++i;
            while (i < toks.size()) {
                const QString &n = toks[i];
                if (n == "prefix" || n == "level" || n == "flags" ||
                    n == "limit") {
                    i += 2;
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
