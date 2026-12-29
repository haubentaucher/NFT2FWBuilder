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

// Well-known TCP/UDP port names (subset of the IANA port list, cf.
// https://en.wikipedia.org/wiki/List_of_TCP_and_UDP_port_numbers)
static QString portName(int port)
{
    static const QHash<int, QString> names = {
        {20, "ftp-data"}, {21, "ftp"}, {22, "ssh"}, {23, "telnet"},
        {25, "smtp"}, {53, "domain"}, {67, "dhcp-server"}, {68, "dhcp-client"},
        {80, "http"}, {110, "pop3"}, {123, "ntp"}, {143, "imap"},
        {161, "snmp"}, {162, "snmptrap"}, {389, "ldap"}, {443, "https"},
        {445, "microsoft-ds"}, {465, "smtps"}, {587, "submission"},
        {636, "ldaps"}, {853, "domain-tls"}, {993, "imaps"}, {995, "pop3s"},
        {1080, "socks"}, {1194, "openvpn"}, {3306, "mysql"},
        {3389, "ms-rdp"}, {5432, "postgresql"}, {5900, "vnc"},
        {8080, "http-proxy"}, {8443, "https-alt"}
    };
    return names.value(port);
}

// dotted netmask -> prefix length ("255.255.255.0" -> 24); -1 if invalid
static int netmaskToBits(const QString &netmask)
{
    int bits = 0;
    bool ok = true;
    for (const QString &o : netmask.split('.')) {
        int v = o.toInt(&ok);
        if (!ok) return -1;
        bits += __builtin_popcount(v);
    }
    return bits;
}

// Special-use IPv4 addresses/blocks, cf.
// https://en.wikipedia.org/wiki/IPv4#Special-use_addresses
static QString specialIPv4Name(const QString &addr, const QString &netmask)
{
    // dotted netmask -> prefix length
    int bits = netmaskToBits(netmask);
    if (bits < 0) return QString();
    static const QVector<QPair<QString, int>> blocks = {
        {"0.0.0.0", 8}, {"10.0.0.0", 8}, {"100.64.0.0", 10},
        {"127.0.0.0", 8}, {"169.254.0.0", 16}, {"172.16.0.0", 12},
        {"192.0.0.0", 24}, {"192.0.2.0", 24}, {"192.88.99.0", 24},
        {"192.168.0.0", 16}, {"198.18.0.0", 15}, {"198.51.100.0", 24},
        {"203.0.113.0", 24}, {"224.0.0.0", 4}, {"240.0.0.0", 4},
        {"255.255.255.255", 32}
    };
    static const QHash<QString, QString> labels = {
        {"0.0.0.0/8", "This network 0.0.0.0/8"},
        {"10.0.0.0/8", "Private use 10.0.0.0/8"},
        {"100.64.0.0/10", "Shared address space (CGNAT) 100.64.0.0/10"},
        {"127.0.0.0/8", "Loopback 127.0.0.0/8"},
        {"169.254.0.0/16", "Link local 169.254.0.0/16"},
        {"172.16.0.0/12", "Private use 172.16.0.0/12"},
        {"192.0.0.0/24", "IETF protocol assignments 192.0.0.0/24"},
        {"192.0.2.0/24", "TEST-NET-1 192.0.2.0/24"},
        {"192.88.99.0/24", "6to4 relay 192.88.99.0/24"},
        {"192.168.0.0/16", "Private use 192.168.0.0/16"},
        {"198.18.0.0/15", "Benchmarking 198.18.0.0/15"},
        {"198.51.100.0/24", "TEST-NET-2 198.51.100.0/24"},
        {"203.0.113.0/24", "TEST-NET-3 203.0.113.0/24"},
        {"224.0.0.0/4", "Multicast 224.0.0.0/4"},
        {"240.0.0.0/4", "Reserved 240.0.0.0/4"},
        {"255.255.255.255/32", "Broadcast 255.255.255.255"}
    };
    const QString key = addr + "/" + QString::number(bits);
    return labels.value(key);
}

// For a host address: label of the special-use block that contains it,
// e.g. 203.0.113.10 -> "TEST-NET-3" (block 203.0.113.0/24)
static QString specialIPv4Contains(const QString &hostAddr)
{
    static const QVector<QPair<quint32, int>> blocks = {
        {0x00000000u, 8}, {0x0A000000u, 8}, {0x64400000u, 10},
        {0x7F000000u, 8}, {0xA9FE0000u, 16}, {0xAC100000u, 12},
        {0xC0000000u, 24}, {0xC0000200u, 24}, {0xC0586300u, 24},
        {0xC0A80000u, 16}, {0xC6120000u, 15}, {0xC6336400u, 24},
        {0xCB007100u, 24}, {0xE0000000u, 4}, {0xF0000000u, 4},
        {0xFFFFFFFFu, 32}
    };
    static const QHash<QString, QString> labels = {
        {"0.0.0.0/8", "This network"}, {"10.0.0.0/8", "Private use"},
        {"100.64.0.0/10", "Shared address space (CGNAT)"},
        {"127.0.0.0/8", "Loopback"}, {"169.254.0.0/16", "Link local"},
        {"172.16.0.0/12", "Private use"}, {"192.0.0.0/24", "IETF protocol"},
        {"192.0.2.0/24", "TEST-NET-1"}, {"192.88.99.0/24", "6to4 relay"},
        {"192.168.0.0/16", "Private use"}, {"198.18.0.0/15", "Benchmarking"},
        {"198.51.100.0/24", "TEST-NET-2"}, {"203.0.113.0/24", "TEST-NET-3"},
        {"224.0.0.0/4", "Multicast"}, {"240.0.0.0/4", "Reserved"},
        {"255.255.255.255/32", "Broadcast"}
    };
    bool ok = false;
    const QStringList parts = hostAddr.split('.');
    if (parts.size() != 4) return QString();
    quint32 a = 0;
    for (const QString &p : parts) {
        int v = p.toInt(&ok);
        if (!ok || v < 0 || v > 255) return QString();
        a = (a << 8) | quint32(v);
    }
    for (int i = 0; i < blocks.size(); ++i) {
        quint32 block = blocks[i].first;
        int bits = blocks[i].second;
        quint32 mask = (bits == 0) ? 0u : (0xFFFFFFFFu << (32 - bits));
        if ((a & mask) == (block & mask)) {
            // label keyed by dotted block/prefix
            QString key = QString("%1.%2.%3.%4/%5")
                .arg((block >> 24) & 255).arg((block >> 16) & 255)
                .arg((block >> 8) & 255).arg(block & 255).arg(bits);
            return labels.value(key);
        }
    }
    return QString();
}

QString Model::findOrCreateIPv4(const QString &addr, const QString &netmask,
                                const QString &setName)
{
    // dedup by address AND netmask: a host 192.168.5.0 and the network
    // 192.168.5.0/24 share the address but are different objects
    for (const FwObject &o : qAsConst(objects)) {
        if ((o.type == FwObject::IPv4 || o.type == FwObject::Network) &&
            o.address == addr && o.netmask == netmask)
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
        const QString special = specialIPv4Name(addr, o.netmask);
        if (!special.isEmpty())
            o.name = special;               // exact special block, e.g. 255.255.255.255
        else {
            const QString inside = specialIPv4Contains(addr);
            if (!inside.isEmpty())
                o.name = addr + " (" + inside + ")";  // host inside a special block
        }
    } else {
        o.type = FwObject::Network;
        // CIDR name, e.g. "192.168.5.0/24" (not the dotted netmask)
        const int bits = netmaskToBits(netmask);
        o.name = bits >= 0 ? addr + "/" + QString::number(bits)
                           : addr + "/" + netmask;
        // dotted netmask to prefix for the special-use lookup
        const QString special = specialIPv4Name(addr, netmask);
        if (!special.isEmpty())
            o.name = special;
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
    if (proto == "udp")
        o.type = FwObject::UDPService;
    else
        o.type = FwObject::TCPService;
    // Name the service after the port that the nft rule actually matches,
    // using the IANA port name when known (e.g. dport 443 -> "tcp https").
    // Unspecified side is 0-0 (src for dport rules, dst for sport rules);
    // a protocol-only rule matches all ports (0-65535 on both sides).
    const bool dportSet = !(dp0 == 0 && dp1 == 0) && !(dp0 == 0 && dp1 == 65535);
    const bool sportSet = !(sp0 == 0 && sp1 == 0) && !(sp0 == 0 && sp1 == 65535);
    if (dportSet && !sportSet) {
        QString pn = (dp0 == dp1) ? portName(dp0) : QString();
        o.name = pn.isEmpty()
            ? QString("%1 dport %2-%3").arg(proto).arg(dp0).arg(dp1)
            : QString("%1 %2").arg(proto, pn);
    } else if (sportSet && !dportSet) {
        QString pn = (sp0 == sp1) ? portName(sp0) : QString();
        o.name = pn.isEmpty()
            ? QString("%1 sport %2-%3").arg(proto).arg(sp0).arg(sp1)
            : QString("%1 sport %2").arg(proto, pn);
    } else if (dportSet && sportSet) {
        o.name = QString("%1 %2-%3 / %4-%5").arg(proto).arg(sp0).arg(sp1).arg(dp0).arg(dp1);
    } else {
        o.name = QString("%1 all ports").arg(proto);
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
