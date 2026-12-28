/*
 * NFT2FWBuilder - NftParser.cpp
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "NftParser.h"

#include <QRegularExpression>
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

// fwbuilder's nftables compiler emits chains named "Cid<objid>.<n>" when a
// rule references several objects: the calling rule jumps to the chain, which
// holds one line per object followed by the verdict or the next jump.
static bool isFwbuilderCidChain(const QString &name)
{
    static QRegularExpression re("^Cid\\d+X\\d+(\\.\\d+)?$");
    return re.match(name).hasMatch();
}

// A "logging chain" (RULE_<n>, In_RULE_<n>, Out_RULE_<n>) holds, after the
// log/verdict merge above, exactly the verdict of the calling rule with
// logging enabled. Content-based check: all rules carry a verdict, logging
// is on and no matches of their own.
static bool isVerdictChain(const Model &model, const QString &table,
                           const QString &chain)
{
    bool any = false;
    for (const NftRule &r : model.rules) {
        if (r.table != table || r.chain != chain)
            continue;
        any = true;
        if (!r.log)
            return false;
        if (r.action != "accept" && r.action != "drop" && r.action != "reject")
            return false;
        if (!r.srcAddrs.isEmpty() || !r.dstAddrs.isEmpty() ||
            !r.proto.isEmpty() || !r.dports.isEmpty() || !r.sports.isEmpty() ||
            !r.iifname.isEmpty() || !r.oifname.isEmpty())
            return false;
    }
    return any;
}

// Fold fwbuilder compiler chains back into the calling rules:
//  - jumps to logging chains become plain rules with log=True and the
//    chain's verdict
//  - jumps to Cid expansion chains are replaced by one rule per expanded
//    object (address lists merged, nested jumps resolved)
// Genuine user-defined chains remain Branch rules.
static void resolveCompilerChains(Model &model)
{
    QSet<QString> consumed;          // chains fully folded away
    bool changed = true;
    int guard = 0;
    while (changed && guard++ < 10) {
        changed = false;
        for (int i = 0; i < model.rules.size(); ++i) {
            NftRule &r = model.rules[i];
            if (r.action != "jump" || r.jumpTarget.isEmpty())
                continue;
            const QString tgt = r.jumpTarget;

            // (a) logging chain: inherit verdict + logging
            if (isVerdictChain(model, r.table, tgt)) {
                for (const NftRule &t : model.rules) {
                    if (t.table == r.table && t.chain == tgt) {
                        r.action = t.action;
                        r.log = true;
                        if (r.rejectWith.isEmpty())
                            r.rejectWith = t.rejectWith;
                        break;
                    }
                }
                r.jumpTarget.clear();
                consumed.insert(tgt);
                changed = true;
                continue;
            }

            // (b) Cid expansion chain
            if (!isFwbuilderCidChain(tgt))
                continue;
            QList<NftRule> ex;
            for (const NftRule &t : model.rules)
                if (t.table == r.table && t.chain == tgt)
                    ex << t;
            if (ex.isEmpty())
                continue;
            // Expansion lines that share verdict, ports and jump target are
            // ONE fwbuilder rule with several address objects: group them.
            QList<NftRule> expanded;
            bool ok = true;
            for (const NftRule &t : ex) {
                NftRule n = r;
                n.jumpTarget.clear();
                n.action.clear();
                for (const QString &a : t.srcAddrs)
                    if (!n.srcAddrs.contains(a)) n.srcAddrs << a;
                for (const QString &a : t.dstAddrs)
                    if (!n.dstAddrs.contains(a)) n.dstAddrs << a;
                if (!t.proto.isEmpty() && n.proto.isEmpty())
                    n.proto = t.proto;
                for (const QString &p : t.dports)
                    if (!n.dports.contains(p)) n.dports << p;
                for (const QString &p : t.sports)
                    if (!n.sports.contains(p)) n.sports << p;
                if (t.markMatch >= 0)
                    n.markMatch = t.markMatch;
                if (n.comment.isEmpty())
                    n.comment = t.comment;
                if (t.action == "jump") {
                    if (isVerdictChain(model, t.table, t.jumpTarget)) {
                        for (const NftRule &v : model.rules) {
                            if (v.table == t.table && v.chain == t.jumpTarget) {
                                n.action = v.action;
                                n.log = true;
                                if (n.rejectWith.isEmpty())
                                    n.rejectWith = v.rejectWith;
                                break;
                            }
                        }
                        consumed.insert(t.jumpTarget);
                    } else if (isFwbuilderCidChain(t.jumpTarget)) {
                        // nested expansion chain: leave for the next pass
                        n.action = "jump";
                        n.jumpTarget = t.jumpTarget;
                    } else {
                        ok = false;
                        break;
                    }
                } else if (t.action == "accept" || t.action == "drop" ||
                           t.action == "reject") {
                    n.action = t.action;
                    n.log = n.log || t.log;
                    if (n.rejectWith.isEmpty())
                        n.rejectWith = t.rejectWith;
                } else if (t.action == "return") {
                    // fwbuilder compiles no-op NAT exclusion rules as a jump
                    // to a chain of bare "return" lines: fold the addresses
                    // and flag the rule for review
                    n.action = "return";
                    n.unknownTokens << "no-op chain (return) folded - verify semantics";
                } else {
                    ok = false;
                    break;
                }
                if (n.action.isEmpty()) {
                    ok = false;
                    break;
                }
                // merge into an existing expansion with identical verdict,
                // jump target and ports: one fwbuilder rule, several objects
                bool merged = false;
                for (NftRule &e : expanded) {
                    if (e.action == n.action && e.jumpTarget == n.jumpTarget &&
                        e.dports == n.dports && e.sports == n.sports &&
                        e.proto == n.proto && e.log == n.log) {
                        for (const QString &a : n.srcAddrs)
                            if (!e.srcAddrs.contains(a)) e.srcAddrs << a;
                        for (const QString &a : n.dstAddrs)
                            if (!e.dstAddrs.contains(a)) e.dstAddrs << a;
                        for (const QString &u : n.unknownTokens)
                            if (!e.unknownTokens.contains(u)) e.unknownTokens << u;
                        merged = true;
                        break;
                    }
                }
                if (!merged)
                    expanded << n;
            }
            if (ok && !expanded.isEmpty()) {
                model.rules.removeAt(i);
                for (int k = expanded.size() - 1; k >= 0; --k)
                    model.rules.insert(i, expanded[k]);
                consumed.insert(tgt);
                changed = true;
                // revisit the inserted rules (they may jump again)
                --i;
            }
        }
        // remove rules of chains that were fully folded away
        for (int i = model.rules.size() - 1; i >= 0; --i)
            if (consumed.contains(model.rules[i].chain))
                model.rules.removeAt(i);
    }

    // Chains matching the fwbuilder compiler patterns that nothing jumps to
    // anymore are leftovers from earlier compilations: drop them.
    QSet<QString> referenced;
    for (const NftRule &r : model.rules)
        if (r.action == "jump" && !r.jumpTarget.isEmpty())
            referenced.insert(r.table + "|" + r.jumpTarget);
    static QRegularExpression ruleChainRe("^((In|Out)_)?RULE_\\d+$");
    for (int i = model.rules.size() - 1; i >= 0; --i) {
        const NftRule &r = model.rules[i];
        const bool compilerChain = isFwbuilderCidChain(r.chain) ||
                                    ruleChainRe.match(r.chain).hasMatch();
        if (compilerChain && !referenced.contains(r.table + "|" + r.chain))
            model.rules.removeAt(i);
    }
}

static void dedupeIdenticalRules(Model &model);

// ---------------------------------------------------------------------------
// Fold chain copies back into one fwbuilder rule
//
// fwbuilder's policy compiler turns ONE policy rule into several nft rules,
// depending on direction, interface and whether the firewall itself is an
// endpoint of the connection (see PolicyCompiler_nft: splitIfSrcMatchesFw /
// splitIfDstMatchesFw, splitIfSrcFWNetwork / splitIfDstFWNetwork,
// splitIfSrcAnyForShadowing / splitIfDstAnyForShadowing,
// decideOnChainIfSrcFW / decideOnChainIfDstFW,
// InterfacePolicyRulesWithOptimization):
//   direction Inbound  -> INPUT (dst = firewall address) + FORWARD
//   direction Outbound -> OUTPUT (src = firewall address) + FORWARD
//   direction Both     -> INPUT + OUTPUT + FORWARD
// An "Any" address is replaced by the firewall's own address in the chain
// where the firewall is the endpoint. Interface rules carry iifname on the
// inbound copies and oifname on the outbound copies.
//
// Reverse mapping: copies in different hook chains with identical signature
// (verdict, service, comment) and a consistent interface are ONE fwbuilder
// rule. Firewall addresses are compiler substitutions for "Any" and are
// dropped from the merged rule; copies that match other addresses must agree
// on them, otherwise the rules merely look alike and stay separate.
static void mergeChainCopies(Model &model)
{
    if (model.rules.isEmpty())
        return;

    // The firewall's own interface addresses (from the "ip a" import).
    QSet<QString> fwAddrs;
    for (const IfaceInfo &f : model.ifaces) {
        if (!f.address.isEmpty()) {
            fwAddrs.insert(f.address);
            fwAddrs.insert(f.address + "/32");
        }
    }

    static const QSet<QString> hooks = {"input", "forward", "output"};

    // interface a compiled copy matches (inbound copies: iifname,
    // outbound copies: oifname, forward copies: either)
    auto ifaceOf = [](const NftRule &r) -> QString {
        if (r.chain == "input")
            return r.iifname;
        if (r.chain == "output")
            return r.oifname;
        return r.iifname.isEmpty() ? r.oifname : r.iifname;
    };

    auto isCandidate = [&](const NftRule &r) -> bool {
        if (!hooks.contains(r.chain))
            return false;
        if (r.action != "accept" && r.action != "drop" && r.action != "reject" &&
            r.action != "mark" && !(r.action == "jump" && !r.jumpTarget.isEmpty()))
            return false;
        // a forward copy matching different interfaces on both sides is not
        // a simple per-interface expansion
        if (!r.iifname.isEmpty() && !r.oifname.isEmpty() && r.iifname != r.oifname)
            return false;
        return true;
    };

    auto sigOf = [](const NftRule &r) -> QString {
        return QStringList{r.table, r.action, r.jumpTarget, r.log ? "1" : "0",
                            r.rejectWith, r.proto, r.dports.join(","),
                            r.sports.join(","), r.icmpType,
                            QString::number(r.markMatch), r.ctStates.join(","),
                            r.negSrc ? "!" : "", r.negDst ? "!" : "",
                            r.comment}
            .join("|");
    };

    // group: signature + interface -> rule indexes, in model order
    QMap<QString, QMap<QString, QList<int>>> groups;
    for (int i = 0; i < model.rules.size(); ++i) {
        const NftRule &r = model.rules[i];
        if (!isCandidate(r))
            continue;
        groups[sigOf(r)][ifaceOf(r)].append(i);
    }

    QSet<int> consumed;
    struct Merged { int at; NftRule rule; };
    QList<Merged> merged;

    for (auto it = groups.constBegin(); it != groups.constEnd(); ++it) {
        for (auto git = it.value().constBegin(); git != it.value().constEnd(); ++git) {
            const QList<int> &idx = git.value();
            if (idx.size() < 2)
                continue;
            // require copies in at least two different hook chains
            QSet<QString> chains;
            for (int i : idx)
                chains.insert(model.rules[i].chain);
            if (chains.size() < 2)
                continue;

            // Addresses: copies that only match the firewall's own address
            // carry the compiler's substitution for "Any". All other copies
            // must agree on the addresses per field; if they do not, these
            // are different rules that merely look alike - do not merge.
            QStringList src, dst;
            bool consistent = true;
            auto collect = [&](const QList<int> &idx, bool srcField,
                               QStringList *acc) {
                for (int i : idx) {
                    const NftRule &c = model.rules[i];
                    const QStringList &in = srcField ? c.srcAddrs : c.dstAddrs;
                    QStringList others;
                    for (const QString &a : in)
                        if (!fwAddrs.contains(a) && !others.contains(a))
                            others << a;
                    if (others.isEmpty())
                        continue;              // "Any" substitution
                    if (acc->isEmpty())
                        *acc = others;
                    else if (*acc != others)
                        consistent = false;
                }
            };
            collect(idx, true, &src);
            collect(idx, false, &dst);
            if (!consistent)
                continue;                      // not copies of one rule
            for (int i : idx)
                consumed.insert(i);

            NftRule n = model.rules[idx.first()];
            n.srcAddrs = src;
            n.dstAddrs = dst;

            // one fwbuilder rule: direction from the chains the compiler
            // chose, interface from the copies
            const bool hasIn = chains.contains("input");
            const bool hasOut = chains.contains("output");
            n.direction = (hasIn && hasOut) ? "Both"
                         : hasIn            ? "Inbound"
                                           : "Outbound";
            n.chain = hasIn ? "input" : "output";
            const QString iface = git.key();
            n.iifname = iface;
            n.oifname.clear();
            n.unknownTokens << QString("merged from %1 chain copies (%2)")
                                  .arg(idx.size())
                                  .arg(QStringList(chains.values()).join(","));
            merged.append({idx.first(), n});
        }
    }

    if (merged.isEmpty())
        return;

    QList<NftRule> out;
    QSet<int> inserted;
    for (int i = 0; i < model.rules.size(); ++i) {
        if (consumed.contains(i))
            continue;
        for (int k = 0; k < merged.size(); ++k) {
            if (merged[k].at == i && !inserted.contains(k)) {
                out << merged[k].rule;
                inserted.insert(k);
            }
        }
        out << model.rules[i];
    }
    // merged groups whose first copy came last keep their order
    for (int k = 0; k < merged.size(); ++k)
        if (!inserted.contains(k))
            out << merged[k].rule;
    model.rules = out;

    dedupeIdenticalRules(model);
}

// Remove rules that are identical in everything the exporter writes.
// Direction is compared in its effective form: an unmerged rule with empty
// direction is exported with the direction derived from its chain.
static void dedupeIdenticalRules(Model &model)
{
    auto effDir = [](const NftRule &r) -> QString {
        if (!r.direction.isEmpty())
            return r.direction;
        if (r.chain == "input") return "Inbound";
        if (r.chain == "output") return "Outbound";
        return "Both";
    };
    auto sameRule = [&](const NftRule &a, const NftRule &b) -> bool {
        return a.table == b.table && a.chain == b.chain && a.action == b.action &&
               a.jumpTarget == b.jumpTarget && a.log == b.log &&
               a.rejectWith == b.rejectWith && a.proto == b.proto &&
               a.dports == b.dports && a.sports == b.sports &&
               a.icmpType == b.icmpType && a.markMatch == b.markMatch &&
               a.ctStates == b.ctStates && a.negSrc == b.negSrc &&
               a.negDst == b.negDst && a.srcAddrs == b.srcAddrs &&
               a.dstAddrs == b.dstAddrs && a.iifname == b.iifname &&
               a.oifname == b.oifname && effDir(a) == effDir(b) &&
               a.comment == b.comment && a.markSet == b.markSet &&
               a.masquerade == b.masquerade;
    };
    for (int i = 0; i < model.rules.size(); ++i) {
        for (int j = model.rules.size() - 1; j > i; --j)
            if (sameRule(model.rules[i], model.rules[j]))
                model.rules.removeAt(j);
    }
}

// ---------------------------------------------------------------------------
// Merge rules that differ only in their addresses into one multi-object rule
//
// fwbuilder represents "same rule for several addresses" as ONE rule with
// several objects in the Src/Dst element. The nft ruleset (and our Cid chain
// expansion) often has one line per address instead. Merging is only
// semantics-preserving if all rules agree on one address field:
//   (A1,X) + (A2,X)  ->  ({A1,A2}, X)   ok
//   (A,X1) + (A,X2)  ->  (A, {X1,X2})   ok
//   (A,X) + (B,Y)    ->  would become ({A,B},{X,Y}) = NOT equivalent, skip
static void mergeAddressVariants(Model &model)
{
    auto effDir = [](const NftRule &r) -> QString {
        if (!r.direction.isEmpty())
            return r.direction;
        if (r.chain == "input") return "Inbound";
        if (r.chain == "output") return "Outbound";
        return "Both";
    };
    QMap<QString, QList<int>> groups;
    for (int i = 0; i < model.rules.size(); ++i) {
        const NftRule &r = model.rules[i];
        if (r.action.isEmpty())
            continue;
        const QString key = QStringList{
            r.table, r.chain, effDir(r), r.action, r.jumpTarget,
            r.log ? "1" : "0", r.rejectWith, r.proto,
            r.dports.join(","), r.sports.join(","), r.icmpType,
            QString::number(r.markMatch), QString::number(r.markSet),
            r.masquerade ? "1" : "0", r.snatTo, r.dnatTo,
            r.ctStates.join(","), r.negSrc ? "!" : "", r.negDst ? "!" : "",
            r.comment, r.iifname, r.oifname}.join("|");
        groups[key].append(i);
    }

    QSet<int> consumed;
    struct Merged { int at; NftRule rule; };
    QList<Merged> merged;
    for (auto it = groups.constBegin(); it != groups.constEnd(); ++it) {
        const QList<int> &idx = it.value();
        if (idx.size() < 2)
            continue;
        // all copies must agree on src or on dst
        QStringList firstSrc = model.rules[idx[0]].srcAddrs;
        QStringList firstDst = model.rules[idx[0]].dstAddrs;
        bool srcAgree = true, dstAgree = true;
        for (int i : idx) {
            if (model.rules[i].srcAddrs != firstSrc) srcAgree = false;
            if (model.rules[i].dstAddrs != firstDst) dstAgree = false;
        }
        if (!srcAgree && !dstAgree)
            continue;                      // (A,X)+(B,Y) would change semantics
        NftRule n = model.rules[idx.first()];
        if (srcAgree) {
            QStringList dst;
            for (int i : idx)
                for (const QString &a : model.rules[i].dstAddrs)
                    if (!dst.contains(a))
                        dst << a;
            n.dstAddrs = dst;
        } else {
            QStringList src;
            for (int i : idx)
                for (const QString &a : model.rules[i].srcAddrs)
                    if (!src.contains(a))
                        src << a;
            n.srcAddrs = src;
        }
        for (int i : idx)
            consumed.insert(i);
        merged.append({idx.first(), n});
    }

    if (merged.isEmpty())
        return;
    QList<NftRule> out;
    QSet<int> inserted;
    for (int i = 0; i < model.rules.size(); ++i) {
        if (consumed.contains(i))
            continue;
        for (int k = 0; k < merged.size(); ++k)
            if (merged[k].at == i && !inserted.contains(k)) {
                out << merged[k].rule;
                inserted.insert(k);
            }
        out << model.rules[i];
    }
    for (int k = 0; k < merged.size(); ++k)
        if (!inserted.contains(k))
            out << merged[k].rule;
    model.rules = out;

    dedupeIdenticalRules(model);
}

int NftParser::parse(const QString &text, Model &model, QStringList &errors)
{    int rules = 0;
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

    // fwbuilder's compiler emits hook chains in upper case (INPUT, FORWARD,
    // PREROUTING ...). Normalize the five standard hooks to lower case so
    // they group into the main rulesets instead of becoming their own tables.
    static const QSet<QString> stdHooks = {"input", "forward", "output",
                                          "prerouting", "postrouting"};
    for (NftRule &r : model.rules) {
        const QString lc = r.chain.toLower();
        if (stdHooks.contains(lc))
            r.chain = lc;
    }

    resolveCompilerChains(model);

    mergeChainCopies(model);
    mergeAddressVariants(model);

    // resolution can fold rules away (compiler chains), so report the real
    // number of rules in the model
    return model.rules.size();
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
