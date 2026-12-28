/*
 * NFT2FWBuilder - model.cpp
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "model.h"

QString Model::newId()
{
    static int n = 0;
    ++n;
    return QString("id-%1").arg(n, 8, 10, QChar('0'));
}

QString Model::uniqueId(const QString &prefix)
{
    static int n = 0;
    ++n;
    return QString("%1-%2").arg(prefix).arg(n, 6, 10, QChar('0'));
}

int Model::ifaceIndex(const QString &name) const
{
    for (int i = 0; i < ifaces.size(); ++i)
        if (ifaces[i].name == name)
            return i;
    return -1;
}

IfaceInfo &Model::iface(const QString &name)
{
    int i = ifaceIndex(name);
    if (i < 0) {
        IfaceInfo f;
        f.name = name;
        f.label = name;
        ifaces.append(f);
        return ifaces.last();
    }
    return ifaces[i];
}

QString Model::findOrCreateIPv4(const QString &addr, const QString &netmask,
                                const QString &setName)
{
    // dedup by address (either a "set:" placeholder or a real CIDR)
    for (const FwObject &o : qAsConst(objects)) {
        if ((o.type == FwObject::IPv4 || o.type == FwObject::Network) &&
            o.address == addr)
            return o.id;
    }
    FwObject o;
    bool isSet = addr.startsWith("set:");
    o.address = addr;
    o.netmask = netmask;
    if (isSet) {
        o.type = FwObject::Network;
        o.name = addr.mid(4);
        o.placeholder = true;
        o.hint = QString("nft set '%1' could not be resolved; enter address/netmask")
                     .arg(addr.mid(4));
    } else if (netmask == "255.255.255.255" || netmask.isEmpty()) {
        o.type = FwObject::IPv4;
        o.name = addr;
        o.netmask = "255.255.255.255";
    } else {
        o.type = FwObject::Network;
        o.name = addr + "/" + netmask;
    }
    o.id = uniqueId(o.type == FwObject::IPv4 ? "ipv4" : "net");
    if (!setName.isEmpty())
        o.name = setName;
    objects.append(o);
    return o.id;
}

static QString svcKey(const QString &proto, int sp0, int sp1, int dp0, int dp1)
{
    return QString("%1|%2|%3|%4|%5").arg(proto).arg(sp0).arg(sp1).arg(dp0).arg(dp1);
}

QString Model::findOrCreateTCP(const QString &proto, int dp0, int dp1, int sp0, int sp1)
{
    QString key = svcKey(proto, sp0, sp1, dp0, dp1);
    for (int i = 0; i < objects.size(); ++i) {
        const FwObject &o = objects[i];
        if ((o.type == FwObject::TCPService || o.type == FwObject::UDPService) &&
            svcKey(o.type == FwObject::TCPService ? "tcp" : "udp",
                   o.sp0, o.sp1, o.dp0, o.dp1) == key)
            return o.id;
    }
    FwObject o;
    if (proto == "udp") {
        o.type = FwObject::UDPService;
        o.name = QString("udp %1-%2 / %3-%4").arg(sp0).arg(sp1).arg(dp0).arg(dp1);
    } else {
        o.type = FwObject::TCPService;
        o.name = QString("tcp %1-%2 / %3-%4").arg(sp0).arg(sp1).arg(dp0).arg(dp1);
    }
    o.sp0 = sp0; o.sp1 = sp1; o.dp0 = dp0; o.dp1 = dp1;
    o.id = uniqueId(proto);
    objects.append(o);
    return o.id;
}

QString Model::findOrCreateICMP(int type)
{
    for (const FwObject &o : qAsConst(objects))
        if (o.type == FwObject::ICMPService && o.icmpType == type)
            return o.id;
    FwObject o;
    o.type = FwObject::ICMPService;
    o.icmpType = type;
    o.name = QString("icmp %1").arg(type);
    o.id = uniqueId("icmp");
    objects.append(o);
    return o.id;
}

QString Model::findOrCreateRange(const QString &start, const QString &end)
{
    for (const FwObject &o : qAsConst(objects))
        if (o.type == FwObject::Range && o.rangeStart == start && o.rangeEnd == end)
            return o.id;
    FwObject o;
    o.type = FwObject::Range;
    o.rangeStart = start;
    o.rangeEnd = end;
    o.name = start + "-" + end;
    o.id = uniqueId("range");
    objects.append(o);
    return o.id;
}

QString Model::findOrCreateTag(int mark)
{
    for (const FwObject &o : qAsConst(objects))
        if (o.type == FwObject::TagService && o.mark == mark)
            return o.id;
    FwObject o;
    o.type = FwObject::TagService;
    o.mark = mark;
    o.name = QString("mark %1").arg(mark);
    o.id = uniqueId("tag");
    objects.append(o);
    return o.id;
}

QString Model::findOrCreateGroup(const QStringList &memberIds, const QString &suggestedName)
{
    QString key = memberIds.join(",");
    for (const FwObject &o : qAsConst(objects))
        if (o.type == FwObject::Group && o.members.join(",") == key)
            return o.id;
    FwObject o;
    o.type = FwObject::Group;
    o.members = memberIds;
    o.name = suggestedName.isEmpty() ? QString("group-%1").arg(objects.size() + 1)
                                     : suggestedName;
    o.id = uniqueId("grp");
    objects.append(o);
    return o.id;
}

bool Model::hasNatRules() const
{
    for (const NftRule &r : rules)
        if (r.table == "nat")
            return true;
    return false;
}

bool Model::hasMangleRules() const
{
    for (const NftRule &r : rules)
        if (r.table == "mangle")
            return true;
    return false;
}

bool Model::hasFilterRules() const
{
    for (const NftRule &r : rules)
        if (r.table == "filter")
            return true;
    return false;
}

QStringList Model::issues() const
{
    QStringList out;
    for (const IfaceInfo &f : ifaces) {
        if (f.placeholder())
            out << QString("Interface '%1' has no IP address; fwbuilder needs one "
                           "(or mark it dynamic/unnumbered/bridge port).")
                       .arg(f.name);
    }
    for (const FwObject &o : objects) {
        if (o.placeholder && !o.hint.isEmpty())
            out << o.hint;
    }
    for (const NftRule &r : rules) {
        if (!r.parsed)
            out << QString("Rule could not be fully parsed (%1): %2")
                       .arg(r.chain, r.raw.left(120));
        for (const QString &t : r.unknownTokens)
            out << QString("Unsupported element '%1' in rule: %2").arg(t, r.raw.left(120));
        const QStringList refs{r.iifname, r.oifname};
        for (const QString &n : refs) {
            const int ix = ifaceIndex(n);
            if (!n.isEmpty() && ix >= 0 && !ifaces[ix].selected)
                out << QString("Interface '%1' is used by rules but not "
                               "selected for the firewall.").arg(n);
        }
    }
    for (const RouteEntry &r : routes) {
        if (!r.dev.isEmpty()) {
            const int ix = ifaceIndex(r.dev);
            if (ix < 0)
                out << QString("Route '%1' uses unknown interface '%2'.")
                           .arg(r.raw.left(60), r.dev);
            else if (!ifaces[ix].selected)
                out << QString("Route '%1' uses interface '%2' that is not "
                               "selected for the firewall.")
                           .arg(r.raw.left(60), r.dev);
        }
    }
    if (rules.isEmpty())
        out << "No rules imported yet. Open an nftables ruleset first.";
    out.removeDuplicates();
    return out;
}
