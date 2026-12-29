/*
 * NFT2FWBuilder - FwbExporter.cpp
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "FwbExporter.h"

#include <QDateTime>
#include <QRegularExpression>
#include <QSet>
#include <algorithm>

QString FwbExporter::esc(const QString &s) const
{
    QString out;
    for (const QChar &c : s) {
        if (c == '&') out += "&amp;";
        else if (c == '<') out += "&lt;";
        else if (c == '>') out += "&gt;";
        else if (c == '"') out += "&quot;";
        else if (c.unicode() > 127) out += QString("&#%1;").arg(c.unicode());
        else out += c;
    }
    return out;
}

QString FwbExporter::cidrToNetmask(const QString &a, QString &bareAddr) const
{
    static QRegularExpression ipRe("^([0-9]{1,3}(\\.[0-9]{1,3}){3})(/([0-9]{1,2}))?$");
    auto m = ipRe.match(a);
    if (!m.hasMatch()) {
        bareAddr = a;
        return QString();
    }
    bareAddr = m.captured(1);
    int bits = (m.capturedStart(4) >= 0) ? m.captured(4).toInt() : 32;
    quint32 mask = (bits == 0) ? 0u : (0xFFFFFFFFu << (32 - bits));
    return QString("%1.%2.%3.%4").arg((mask >> 24) & 255).arg((mask >> 16) & 255)
           .arg((mask >> 8) & 255).arg(mask & 255);
}

QString FwbExporter::exportFwb(const Model &model, const QString &fwNameOverride)
{
    // Build a local copy so object creation during export does not disturb GUI
    Model &m = const_cast<Model &>(model);
    if (!fwNameOverride.isEmpty())
        m.fwName = fwNameOverride;

    // Pre-pass: run the rule serialization once into scratch so that all
    // objects referenced by rules are created BEFORE the object groups are
    // written. Otherwise the .fwb would contain dangling references and
    // fwbuilder refuses to open the file.
    {
        QString scratch;
        writeFirewall(scratch, m);
    }

    QString out;
    out += "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n";
    out += "<!DOCTYPE FWObjectDatabase SYSTEM \"fwbuilder.dtd\">\n";
    out += QString("<FWObjectDatabase xmlns=\"http://www.fwbuilder.org/1.0/\" "
                   "version=\"24\" lastModified=\"%1\" id=\"root\">\n")
               .arg(QDateTime::currentDateTime().toSecsSinceEpoch());
    writeLibrary(out, m);
    out += "</FWObjectDatabase>\n";
    return out;
}

void FwbExporter::writeLibrary(QString &out, const Model &m) const
{
    // attributes match the fork's objects_init.xml.in so the merge into a
    // session tree finds no differing object (cmp) and asks no questions
    out += "  <Library id=\"syslib000\" name=\"Standard\" "
           "comment=\"Standard objects\" color=\"#d4f8ff\" ro=\"True\">\n";
    // The Any* objects must sit directly under Library and must match the
    // fork's standard library (src/res/objects_init.xml.in): sysid0 is
    // AnyNetwork there, not IPv4 - otherwise fwbuilder shows a conflict
    // dialog for "Any" when the file is opened in a session that already
    // has the standard library loaded.
    out += "    <AnyNetwork id=\"sysid0\" name=\"Any\" comment=\"Any Network\" "
           "ro=\"False\" address=\"0.0.0.0\" netmask=\"0.0.0.0\"/>\n";
    out += "    <AnyIPService id=\"sysid1\" name=\"Any\" comment=\"Any IP Service\" "
           "ro=\"False\" protocol_num=\"0\"/>\n";
    out += "    <AnyInterval id=\"sysid2\" name=\"Any\" comment=\"Any Interval\" "
           "ro=\"False\" days_of_week=\"0,1,2,3,4,5,6\" "
           "from_day=\"-1\" from_hour=\"-1\" from_minute=\"-1\" "
           "from_month=\"-1\" from_weekday=\"-1\" from_year=\"-1\" "
           "to_day=\"-1\" to_hour=\"-1\" to_minute=\"-1\" to_month=\"-1\" "
           "to_weekday=\"-1\" to_year=\"-1\"/>\n";
    // No placeholder groups: the fork's standard library uses the stdid* IDs
    // for different objects (stdid20 = UserServices, stdid11 = Time, ...),
    // and the merge asks the user per same-ID object that differs (cmp).
    // The session tree already has the full standard structure; only the
    // Any* objects need to be present here.
    out += "  </Library>\n";

    out += QString("  <Library id=\"%1\" name=\"User\" comment=\"Imported by "
                   "NFT2FWBuilder\" color=\"#d2e0ef\" ro=\"False\">\n")
               .arg("user-lib-0001");
    writeObjects(out, m);
    writeFirewall(out, m);
    out += "  </Library>\n";
}

void FwbExporter::writeObjects(QString &out, const Model &m) const
{
    out += "    <ObjectGroup id=\"user-obj-0001\" name=\"Objects\" comment=\"\" ro=\"False\">\n";
    out += "      <ObjectGroup id=\"user-obj-0002\" name=\"Groups\" comment=\"\" ro=\"False\"/>\n";
    // hosts (IPv4, /32) go to the "Hosts" group, subnets (Network) to the
    // "Networks" group - and must be serialized as <IPv4>/<Network>
    // respectively, otherwise the GUI files subnets under the hosts
    out += "      <ObjectGroup id=\"user-obj-0003\" name=\"Hosts\" comment=\"\" ro=\"False\">\n";
    for (const FwObject &o : m.objects) {
        if (o.type != FwObject::IPv4)
            continue;
        out += QString("        <IPv4 id=\"%1\" name=\"%2\" comment=\"%3\" ro=\"False\" "
                       "address=\"%4\" netmask=\"%5\"/>\n")
                   .arg(o.id, esc(o.name), esc(o.hint), o.address,
                        o.netmask.isEmpty() ? "255.255.255.255" : o.netmask);
    }
    out += "      </ObjectGroup>\n";
    out += "      <ObjectGroup id=\"user-obj-0004\" name=\"Networks\" comment=\"\" ro=\"False\">\n";
    for (const FwObject &o : m.objects) {
        if (o.type != FwObject::Network)
            continue;
        // unresolved placeholders keep an invalid marker in o.address;
        // never write that into the XML
        QString addr = o.address;
        QString cmt = o.hint;
        if (addr.startsWith("set:")) {
            addr = "0.0.0.0";
            cmt = QString("UNRESOLVED nft set '%1' - complete this object!").arg(o.name);
        }
        out += QString("        <Network id=\"%1\" name=\"%2\" comment=\"%3\" ro=\"False\" "
                       "address=\"%4\" netmask=\"%5\"/>\n")
                   .arg(o.id, esc(o.name), esc(cmt), addr,
                        o.netmask.isEmpty() ? "255.255.255.255" : o.netmask);
    }
    out += "      </ObjectGroup>\n";
    out += "      <ObjectGroup id=\"user-obj-0005\" name=\"Address Ranges\" comment=\"\" ro=\"False\">\n";
    for (const FwObject &o : m.objects) {
        if (o.type != FwObject::Range)
            continue;
        out += QString("        <AddressRange id=\"%1\" name=\"%2\" comment=\"\" "
                       "ro=\"False\" start_address=\"%3\" end_address=\"%4\"/>\n")
                   .arg(o.id, esc(o.name), o.rangeStart, o.rangeEnd);
    }
    out += "      </ObjectGroup>\n";
    out += "    </ObjectGroup>\n";
    out += "    <ServiceGroup id=\"user-svc-0001\" name=\"Services\" comment=\"\" ro=\"False\">\n";
    for (const FwObject &o : m.objects) {
        switch (o.type) {
        case FwObject::TCPService:
            out += QString("        <TCPService id=\"%1\" name=\"%2\" comment=\"\" "
                           "ro=\"False\" src_range_start=\"%3\" src_range_end=\"%4\" "
                           "dst_range_start=\"%5\" dst_range_end=\"%6\" "
                           "urg_flag=\"False\" ack_flag=\"False\" psh_flag=\"False\" "
                           "rst_flag=\"False\" syn_flag=\"False\" fin_flag=\"False\" "
                           "urg_flag_mask=\"False\" ack_flag_mask=\"False\" "
                           "psh_flag_mask=\"False\" rst_flag_mask=\"False\" "
                           "syn_flag_mask=\"False\" fin_flag_mask=\"False\"/>\n")
                       .arg(o.id, esc(o.name)).arg(o.sp0).arg(o.sp1).arg(o.dp0).arg(o.dp1);
            break;
        case FwObject::UDPService:
            out += QString("        <UDPService id=\"%1\" name=\"%2\" comment=\"\" "
                           "ro=\"False\" src_range_start=\"%3\" src_range_end=\"%4\" "
                           "dst_range_start=\"%5\" dst_range_end=\"%6\"/>\n")
                       .arg(o.id, esc(o.name)).arg(o.sp0).arg(o.sp1).arg(o.dp0).arg(o.dp1);
            break;
        case FwObject::ICMPService:
            out += QString("        <ICMPService id=\"%1\" name=\"%2\" comment=\"\" "
                           "ro=\"False\" type=\"%3\" code=\"-1\"/>\n")
                       .arg(o.id, esc(o.name)).arg(o.icmpType);
            break;
        case FwObject::TagService:
            out += QString("        <TagService id=\"%1\" name=\"%2\" comment=\"\" "
                           "ro=\"False\" tagcode=\"%3\"/>\n")
                       .arg(o.id, esc(o.name)).arg(o.mark);
            break;
        default:
            break;
        }
    }
    out += "    </ServiceGroup>\n";
}

const char *FwbExporter::actionToFwb(const QString &a)
{
    if (a == "accept") return "Accept";
    if (a == "drop") return "Deny";
    if (a == "reject") return "Reject";
    if (a == "jump") return "Branch";
    return "Continue";
}

QString FwbExporter::srcOrDstRefs(const Model &m, const QStringList &items,
                                  bool any, bool &neg) const
{
    if (items.isEmpty())
        return QString("<ObjectRef ref=\"sysid0\"/>\n");
    Q_UNUSED(any)
    Q_UNUSED(neg)
    QString s;
    for (const QString &a : items) {
        QString bare, mask;
        if (a == "0.0.0.0/0" || a == "any") {
            s += "          <ObjectRef ref=\"sysid0\"/>\n";
            continue;
        }
        // address range "192.0.2.100-192.0.2.200" -> fwbuilder AddressRange
        static QRegularExpression rangeRe(
            "^([0-9]{1,3}(\\.[0-9]{1,3}){3})-([0-9]{1,3}(\\.[0-9]{1,3}){3})$");
        auto rm = rangeRe.match(a);
        if (rm.hasMatch()) {
            const_cast<Model &>(m).findOrCreateRange(rm.captured(1), rm.captured(3));
            for (const FwObject &o : m.objects)
                if (o.type == FwObject::Range && o.rangeStart == rm.captured(1) &&
                    o.rangeEnd == rm.captured(3)) {
                    s += QString("          <ObjectRef ref=\"%1\"/>\n").arg(o.id);
                    break;
                }
            continue;
        }
        mask = cidrToNetmask(a, bare);
        // the whole IPv4 space is "Any" (sysid0), however it is spelled:
        // "0.0.0.0/0", "0.0.0.0/00", ... A bare "0.0.0.0" stays a /32 host,
        // because in nft it matches only packets with that exact address
        // (e.g. DHCP clients) and must not be widened to Any.
        if (bare == "0.0.0.0" && mask == "0.0.0.0") {
            s += "          <ObjectRef ref=\"sysid0\"/>\n";
            continue;
        }
        QString addr;
        if (mask.isEmpty()) {
            // not an IP literal: nft named set -> placeholder object
            addr = a.startsWith("set:") ? a : "set:" + a;
            const_cast<Model &>(m).findOrCreateIPv4(addr, "255.255.255.255");
            for (const FwObject &o : m.objects)
                if (o.address == addr) {
                    s += QString("          <ObjectRef ref=\"%1\"/>\n").arg(o.id);
                    break;
                }
            continue;
        }
        QString id = const_cast<Model&>(m).findOrCreateIPv4(bare, mask);
        s += QString("          <ObjectRef ref=\"%1\"/>\n").arg(id);
    }
    return s;
}

QString FwbExporter::srvRefs(const Model &m, const NftRule &r) const
{
    if (r.markMatch >= 0) {
        QString id = const_cast<Model&>(m).findOrCreateTag(r.markMatch);
        return QString("          <ServiceRef ref=\"%1\"/>\n").arg(id);
    }
    if (r.proto != "tcp" && r.proto != "udp" && r.proto != "icmp") {
        if (r.dports.isEmpty() && r.sports.isEmpty())
            return "          <ServiceRef ref=\"sysid1\"/>\n";
        return "          <ServiceRef ref=\"sysid1\"/>\n";
    }
    Model &mm = const_cast<Model &>(m);
    QString s;
    if (!r.dports.isEmpty()) {
        for (const QString &p : r.dports) {
            int a = 0, b = 0;
            if (p.contains(':')) {
                QStringList pr = p.split(':');
                a = pr[0].toInt(); b = pr[1].toInt();
            } else {
                a = b = p.toInt();
            }
            s += QString("          <ServiceRef ref=\"%1\"/>\n")
                     // dport rule: source port range stays 0-0 (unspecified);
                     // service is named after the destination port
                     .arg(mm.findOrCreateTCP(r.proto, a, b, 0, 0));
        }
        return s;
    }
    if (!r.sports.isEmpty()) {
        for (const QString &p : r.sports) {
            int a = 0, b = 0;
            if (p.contains(':')) {
                QStringList pr = p.split(':');
                a = pr[0].toInt(); b = pr[1].toInt();
            } else {
                a = b = p.toInt();
            }
            s += QString("          <ServiceRef ref=\"%1\"/>\n")
                     // sport rule: destination port range stays 0-0
                     .arg(mm.findOrCreateTCP(r.proto, 0, 0, a, b));
        }
        return s;
    }
    if (r.proto == "icmp") {
        int t = r.icmpType.isEmpty() ? -1 : r.icmpType.toInt();
        // named icmp types
        if (t < 0) {
            static QHash<QString,int> named = {
                {"echo-request", 8}, {"echo-reply", 0}, {"destination-unreachable", 3},
                {"port-unreachable", 3}, {"time-exceeded", 11}, {"parameter-problem", 12},
                {"router-advertisement", 9}, {"router-solicitation", 10},
                {"timestamp-request", 13}, {"timestamp-reply", 14} };
            t = named.value(r.icmpType, -1);
        }
        if (t < 0)
            return "          <ServiceRef ref=\"sysid1\"/>\n";
        return QString("          <ServiceRef ref=\"%1\"/>\n")
                   .arg(mm.findOrCreateICMP(t));
    }
    // proto without ports: create "all ports" service (0-65535) of that protocol
    s += QString("          <ServiceRef ref=\"%1\"/>\n")
             .arg(mm.findOrCreateTCP(r.proto, 0, 65535, 0, 65535));
    return s;
}

QString FwbExporter::ifaceId(const QString &name) const
{
    return m_ifaceIds.value(name);
}

void FwbExporter::buildIfaceIds(const Model &m) const
{
    m_ifaceIds.clear();
    int i = 0;
    for (const IfaceInfo &f : m.ifaces) {
        if (!f.selected)
            continue;
        ++i;
        m_ifaceIds.insert(f.name,
                          QString("user-iface-%1").arg(i, 4, 10, QChar('0')));
    }
}

void FwbExporter::writeFirewall(QString &out, const Model &m) const
{
    buildIfaceIds(m);
    QString fwId = "user-fw-0001";
    out += QString("    <Firewall id=\"%1\" host_OS=\"%2\" inactive=\"False\" "
                   "lastCompiled=\"0\" lastInstalled=\"0\" lastModified=\"%3\" "
                   "platform=\"nftables\" version=\"\" name=\"%4\" comment=\"%5\" ro=\"False\">\n")
               .arg(fwId, esc(m.hostOs))
               .arg(QDateTime::currentDateTime().toSecsSinceEpoch())
               .arg(esc(m.fwName), esc(m.fwComment));

    if (m.hasNatRules())
        writeNat(out, m);
    else
        out += "      <NAT id=\"user-nat-0001\" name=\"NAT\" comment=\"\" ro=\"False\" "
               "ipv4_rule_set=\"False\" ipv6_rule_set=\"False\" top_rule_set=\"True\">"
               "<RuleSetOptions/></NAT>\n";

    writePolicy(out, m, "Policy", "filter", true);

    if (m.hasMangleRules())
        writePolicy(out, m, "Mangle", "mangle", false);

    // fwbuilder requires a Routing ruleset on every Firewall (DTD content
    // model: NAT*, Policy*, Routing, Interface*, Management?, FirewallOptions?)
    writeRouting(out, m);

    // interfaces (only the ones selected for this firewall) -----------------
    int i = 0;
    for (const IfaceInfo &f : m.ifaces) {
        if (!f.selected)
            continue;
        ++i;
        QString ifId = QString("user-iface-%1").arg(i, 4, 10, QChar('0'));
        out += QString("      <Interface id=\"%1\" bridgeport=\"False\" dyn=\"%2\" "
                       "label=\"%3\" mgmt=\"False\" security_level=\"%4\" "
                       "unnum=\"%5\" name=\"%6\" "
                       "comment=\"\" ro=\"False\">\n")
                   .arg(ifId)
                   .arg(QString(f.dynamic ? "True" : "False"))
                   .arg(esc(f.label))
                   .arg(f.securityLevel)
                   .arg(QString(f.unnumbered ? "True" : "False"))
                   .arg(esc(f.name));
        if (!f.address.isEmpty()) {
            out += QString("        <IPv4 id=\"user-iface-%1-ip\" name=\"%2:ip\" "
                           "comment=\"\" ro=\"False\" address=\"%3\" netmask=\"%4\"/>\n")
                       .arg(i, 4, 10, QChar('0')).arg(esc(f.name))
                       .arg(f.address, f.netmask.isEmpty() ? "255.255.255.0" : f.netmask);
        }
        out += "        <InterfaceOptions>\n";
        out += QString("          <Option name=\"type\">%1</Option>\n")
                   .arg(f.bridgePort ? "bridge_port" : "ethernet");
        out += "        </InterfaceOptions>\n";
        out += "      </Interface>\n";
    }

    out += "      <Management address=\"0.0.0.0\">\n";
    out += "        <SNMPManagement enabled=\"False\" snmp_read_community=\"\" "
           "snmp_write_community=\"\"/>\n";
    out += "      </Management>\n";
    out += "      <FirewallOptions>\n";
    out += "        <Option name=\"accept_new_tcp_with_no_syn\">False</Option>\n";
    // native nftables backend is always atomic; without this explicit option
    // the driver aborts with "Native nftables requires atomic mode"
    out += "        <Option name=\"use_nftables_atomic\">True</Option>\n";
    out += "      </FirewallOptions>\n";
    out += "    </Firewall>\n";
}

// Sort key for comment grouping: the comment as it appears in the exported
// rule (including the "nft ct state: ..." suffix), so rules that differ only
// in ct state are not grouped together.
static QString ruleGroupKey(const NftRule &r)
{
    QString c = r.comment.trimmed();
    if (!r.ctStates.isEmpty())
        c += (c.isEmpty() ? QString() : QString(" | ")) +
             QString("nft ct state: %1").arg(r.ctStates.join(","));
    return c;
}

// Stable sort by comment; rules WITHOUT a comment stay at the end (in their
// original order), so a catch-all rule is not moved to the front.
static void sortByComment(QList<const NftRule *> &rules)
{
    std::stable_sort(rules.begin(), rules.end(),
        [](const NftRule *a, const NftRule *b) {
            const QString ka = ruleGroupKey(*a), kb = ruleGroupKey(*b);
            if (ka.isEmpty()) return false;   // empty sorts last
            if (kb.isEmpty()) return true;
            return ka < kb;
        });
}

void FwbExporter::writePolicy(QString &out, const Model &m, const QString &rsName,
                              const QString &table, bool topRuleSet) const
{
    // collect rules of that table; group standard chains into the main ruleset,
    // custom chains get their own named ruleset (fwbuilder jump semantics)
    struct Ruleset { QString name; QList<const NftRule *> rules; };
    QList<Ruleset> sets;
    QHash<QString, int> byName;
    auto ensure = [&](const QString &n) -> int {
        if (byName.contains(n)) return byName[n];
        Ruleset rs; rs.name = n;
        sets.append(rs);
        byName[n] = sets.size() - 1;
        return sets.size() - 1;
    };

    static const QSet<QString> stdChains = {"input", "forward", "output",
                                           "prerouting", "postrouting"};
    for (const NftRule &r : m.rules) {
        if (r.table != table)
            continue;
        QString n = rsName;
        if (!stdChains.contains(r.chain))
            n = r.chain;
        int idx = ensure(n);
        sets[idx].rules.append(&r);
    }
    if (sets.isEmpty())
        return;

    // optionally group rules with identical comments next to each other
    if (m.groupRulesByComment)
        for (Ruleset &rs : sets)
            sortByComment(rs.rules);

    int pos = 0;
    int rsNo = 0;
    for (const Ruleset &rs : sets) {
        ++rsNo;
        out += QString("      <Policy id=\"user-pol-%1-%2\" name=\"%3\" comment=\"\" "
                       "ro=\"False\" ipv4_rule_set=\"False\" ipv6_rule_set=\"False\" "
                       "top_rule_set=\"%4\">\n")
                   .arg(table).arg(rsNo).arg(esc(rs.name))
                   .arg((topRuleSet && rs.name == rsName) ? "True" : "False");
        int rpos = 0;
        QSet<QString> seenRules;   // skip rules that export identically
        for (const NftRule *rp : rs.rules) {
            const NftRule &r = *rp;
            bool neg = false;
            QString ruleId = QString("user-rule-%1-%2").arg(table).arg(++pos);
            QString ruleComment = r.comment.trimmed();
            if (!r.ctStates.isEmpty())
                ruleComment += (ruleComment.isEmpty() ? QString() : " | ") +
                               QString("nft ct state: %1")
                                   .arg(r.ctStates.join(","));
            QString direction = r.direction; // reconstructed by the parser
            if (direction.isEmpty()) {
                direction = "Both";
                if (r.chain == "input") direction = "Inbound";
                else if (r.chain == "output") direction = "Outbound";
            }
            QString block;
            block += QString("        <PolicyRule id=\"%1\" action=\"%2\" "
                             "direction=\"%3\" disabled=\"False\" group=\"\" "
                             "log=\"%4\" position=\"%5\" comment=\"%6\">\n")
                         .arg(ruleId)
                         .arg(r.action == "mark" ? "Continue" : actionToFwb(r.action))
                         .arg(direction)
                         .arg(r.log ? "True" : "False")
                         .arg(rpos)
                         .arg(esc(ruleComment));
            neg = r.negSrc;
            block += "          <Src neg=\"" + QString(r.negSrc ? "True" : "False") + "\">\n";
            block += srcOrDstRefs(m, r.srcAddrs, true, neg);
            block += "          </Src>\n";
            neg = r.negDst;
            block += "          <Dst neg=\"" + QString(r.negDst ? "True" : "False") + "\">\n";
            block += srcOrDstRefs(m, r.dstAddrs, true, neg);
            block += "          </Dst>\n";
            block += "          <Srv neg=\"False\">\n";
            block += srvRefs(m, r);
            block += "          </Srv>\n";
            block += "          <Itf neg=\"False\">\n";
            QString itfRef;
            if (!r.iifname.isEmpty() || !r.oifname.isEmpty())
                itfRef = ifaceId(r.iifname.isEmpty() ? r.oifname : r.iifname);
            // unknown/unset interface: reference AnyNetwork (sysid0), the same
            // way the fwbuilder GUI encodes "Any" in the Interface column.
            // An empty <Itf/> element segfaults the nftables compiler.
            if (itfRef.isEmpty())
                itfRef = "sysid0";
            block += QString("            <ObjectRef ref=\"%1\"/>\n").arg(itfRef);
            block += "          </Itf>\n";
            block += "          <When neg=\"False\">\n";
            block += "            <IntervalRef ref=\"sysid2\"/>\n";
            block += "          </When>\n";
            block += "          <PolicyRuleOptions>\n";
            if (r.action == "jump" && !r.jumpTarget.isEmpty()) {
                block += QString("            <Option name=\"branch_name\">%1</Option>\n")
                             .arg(esc(r.jumpTarget));
            }
            if (r.action == "reject") {
                block += "            <Option name=\"action_on_reject\">ICMP "
                         "port unreachable</Option>\n";
            }
            if (r.action == "mark" && r.markSet >= 0) {
                block += QString("            <Option name=\"ipt_mark\">%1</Option>\n")
                             .arg(r.markSet);
                if (r.markConn)
                    block += "            <Option name=\"ipt_mark_connections\">True</Option>\n";
            }
            if (r.proto == "tcp")
                block += "            <Option name=\"stateless\">False</Option>\n";
            block += "          </PolicyRuleOptions>\n";
            block += "        </PolicyRule>\n";
            // duplicate check on the exported content (id/position stripped)
            QString sig = block;
            sig.remove(QRegularExpression("id=\"[^\"]*\""))
               .remove(QRegularExpression("position=\"[^\"]*\""));
            if (seenRules.contains(sig))
                continue;
            seenRules.insert(sig);
            ++rpos;
            out += block;
        }
        out += "        <RuleSetOptions/>\n";
        out += "      </Policy>\n";
    }
}

void FwbExporter::writeNat(QString &out, const Model &m) const
{
    out += "      <NAT id=\"user-nat-0001\" name=\"NAT\" comment=\"\" ro=\"False\" "
           "ipv4_rule_set=\"False\" ipv6_rule_set=\"False\" top_rule_set=\"True\">\n";
    int pos = 0;
    QList<const NftRule *> natRules;
    for (const NftRule &r : m.rules)
        if (r.table == "nat")
            natRules.append(&r);
    if (m.groupRulesByComment)
        sortByComment(natRules);
    for (const NftRule *rp : natRules) {
        const NftRule &r = *rp;
        bool neg = false;
        out += QString("        <NATRule id=\"user-natrule-%1\" action=\"Translate\" "
                       "disabled=\"False\" "
                       "group=\"\" position=\"%2\" comment=\"%3\">\n")
                   .arg(++pos).arg(pos - 1).arg(esc(r.comment));
        out += "          <OSrc neg=\"False\">\n";
        out += srcOrDstRefs(m, r.srcAddrs, true, neg);
        out += "          </OSrc>\n";
        out += "          <ODst neg=\"False\">\n";
        out += srcOrDstRefs(m, r.dstAddrs, true, neg);
        out += "          </ODst>\n";
        out += "          <OSrv neg=\"False\">\n";
        out += srvRefs(m, r);
        out += "          </OSrv>\n";

        // translated side -------------------------------------------------------
        out += "          <TSrc neg=\"False\">\n";
        if (r.action == "snat" && !r.snatTo.isEmpty()) {
            QString bare, mask = cidrToNetmask(r.snatTo, bare);
            if (mask.isEmpty()) { bare = r.snatTo; mask = "255.255.255.255"; }
            if (bare == "0.0.0.0" && mask == "0.0.0.0")
                out += "            <ObjectRef ref=\"sysid0\"/>\n";  // snat to 0.0.0.0/0 = Any
            else {
                QString id = const_cast<Model&>(m).findOrCreateIPv4(bare, mask);
                out += QString("            <ObjectRef ref=\"%1\"/>\n").arg(id);
            }
        } else if (r.action == "masquerade") {
            const QString refId = ifaceId(r.oifname);
            if (!refId.isEmpty())
                out += QString("            <ObjectRef ref=\"%1\"/>\n").arg(refId);
            else
                out += "            <ObjectRef ref=\"sysid0\"/>\n";
        } else {
            out += "            <ObjectRef ref=\"sysid0\"/>\n";
        }
        out += "          </TSrc>\n";
        out += "          <TDst neg=\"False\">\n";
        if (r.action == "dnat" && !r.dnatTo.isEmpty()) {
            QString bare, mask = cidrToNetmask(r.dnatTo, bare);
            if (mask.isEmpty()) { bare = r.dnatTo; mask = "255.255.255.255"; }
            if (bare == "0.0.0.0" && mask == "0.0.0.0")
                out += "            <ObjectRef ref=\"sysid0\"/>\n";  // dnat to 0.0.0.0/0 = Any
            else {
                QString id = const_cast<Model&>(m).findOrCreateIPv4(bare, mask);
                out += QString("            <ObjectRef ref=\"%1\"/>\n").arg(id);
            }
        } else {
            out += "            <ObjectRef ref=\"sysid0\"/>\n";
        }
        out += "          </TDst>\n";
        out += "          <TSrv neg=\"False\">\n";
        if ((r.action == "dnat" || r.action == "snat") &&
            (r.dnatTo.contains(':') || r.snatTo.contains(':'))) {
            QString p = r.action == "dnat" ? r.dnatTo : r.snatTo;
            int port = p.section(':', 1).section('-', 0, 0).toInt();
            QString id = const_cast<Model&>(m).findOrCreateTCP(
                r.proto.isEmpty() ? "tcp" : r.proto, port, port, 0, 0);
            out += QString("            <ServiceRef ref=\"%1\"/>\n").arg(id);
        } else {
            out += "            <ServiceRef ref=\"sysid1\"/>\n";
        }
        out += "          </TSrv>\n";
        // GUI-style "Any": reference AnyNetwork (sysid0), never an empty
        // element - empty interface elements segfault the nft compiler
        QString inbRef = ifaceId(r.iifname);
        QString outbRef = ifaceId(r.oifname);
        if (inbRef.isEmpty())
            inbRef = "sysid0";
        if (outbRef.isEmpty())
            outbRef = "sysid0";
        out += QString("          <ItfInb neg=\"False\">\n"
                       "            <ObjectRef ref=\"%1\"/>\n"
                       "          </ItfInb>\n").arg(inbRef);
        out += QString("          <ItfOutb neg=\"False\">\n"
                       "            <ObjectRef ref=\"%1\"/>\n"
                       "          </ItfOutb>\n").arg(outbRef);
        out += "          <NATRuleOptions/>\n";
        out += "        </NATRule>\n";
    }
    out += "        <RuleSetOptions/>\n";
    out += "      </NAT>\n";
}

void FwbExporter::writeRouting(QString &out, const Model &m) const
{
    out += "      <Routing id=\"user-routing-0001\" name=\"Routing\" comment=\"\" "
           "ro=\"False\" ipv4_rule_set=\"False\" ipv6_rule_set=\"False\" "
           "top_rule_set=\"True\">\n";
    int pos = 0;
    for (const RouteEntry &r : m.routes) {
        QString dstRef = "sysid0";          // "default" -> Any
        if (r.dst != "default") {
            QString bare, mask = cidrToNetmask(r.dst, bare);
            if (mask.isEmpty()) {
                bare = r.dst;
                mask = "255.255.255.255";
            }
            // "0.0.0.0/0" (how some systems print the default route) is Any too
            if (!(bare == "0.0.0.0" && mask == "0.0.0.0"))
                dstRef = const_cast<Model &>(m).findOrCreateIPv4(bare, mask);
        }
        QString gtwRef;
        if (!r.gateway.isEmpty())
            gtwRef = const_cast<Model &>(m).findOrCreateIPv4(r.gateway,
                                                             "255.255.255.255");
        out += QString("        <RoutingRule id=\"user-rroute-%1\" disabled=\"False\" "
                       "position=\"%2\" comment=\"ip route: %3\" group=\"\">\n")
                   .arg(pos + 1).arg(pos).arg(esc(r.raw));
        out += QString("          <RDst neg=\"False\">\n"
                       "            <ObjectRef ref=\"%1\"/>\n"
                       "          </RDst>\n").arg(dstRef);
        out += "          <RGtw neg=\"False\">\n";
        if (!gtwRef.isEmpty())
            out += QString("            <ObjectRef ref=\"%1\"/>\n").arg(gtwRef);
        out += "          </RGtw>\n";
        out += "          <RItf neg=\"False\">\n";
        QString itfRef = ifaceId(r.dev);
        if (itfRef.isEmpty())
            itfRef = "sysid0";   // "Any" like the GUI writes it, not an empty element
        out += QString("            <ObjectRef ref=\"%1\"/>\n").arg(itfRef);
        out += "          </RItf>\n";
        out += "          <RoutingRuleOptions/>\n";
        out += "        </RoutingRule>\n";
        ++pos;
    }
    out += "        <RuleSetOptions/>\n";
    out += "      </Routing>\n";
}
