/*
 * NFT2FWBuilder - model.h
 * Shared data model: parsed nft rules, fwbuilder-style objects, interfaces.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef MODEL_H
#define MODEL_H

#include <QString>
#include <QStringList>
#include <QList>
#include <QHash>

// ---------------------------------------------------------------------------
// Parsed nft rule
// ---------------------------------------------------------------------------
struct NftRule
{
    QString table;              // filter / nat / mangle (nft table name)
    QString chain;              // input / forward / output / prerouting / postrouting / custom
    int position = 0;
    QString raw;                // original rule text (trimmed)
    QString comment;

    // matches
    QStringList srcAddrs;       // CIDR or bare IP; "set:name" for nft sets
    QStringList dstAddrs;
    bool negSrc = false, negDst = false;
    QString proto;              // tcp / udp / icmp (empty = any)
    QStringList dports;         // "80" or "1000:2000" entries
    QStringList sports;
    QString icmpType;
    QString iifname, oifname;
    // Direction reconstructed from merged chain copies (fwbuilder compiler
    // semantics). Empty -> derive from chain (input=Inbound, output=Outbound).
    QString direction;          // "Inbound" / "Outbound" / "Both"
    int markMatch = -1;         // >=0: meta mark match
    bool log = false;
    QStringList ctStates;       // e.g. "established,related" (informational)
    QString jumpTarget;         // target chain for jump/goto

    // action
    QString action;             // accept / drop / reject / snat / dnat / masquerade / mark
    QString snatTo, dnatTo;     // address (or address:port)
    bool masquerade = false;
    int markSet = -1;
    bool markConn = false;      // ct mark set follows
    QString rejectWith;

    // parse diagnostics
    bool parsed = false;
    QStringList unknownTokens;  // tokens we could not map (GUI shows them)

    bool isNatAction() const { return action == "snat" || action == "dnat" || action == "masquerade"; }
    bool isMarkAction() const { return action == "mark"; }
};

// ---------------------------------------------------------------------------
// fwbuilder-style object created during import (editable in the GUI)
// ---------------------------------------------------------------------------
struct FwObject
{
    enum Type { IPv4, Network, Range, Group, TCPService, UDPService, ICMPService, TagService };
    Type type;
    QString id;
    QString name;
    QString address;            // IPv4 / Network
    QString netmask;
    QString rangeStart;         // Range: first dotted IPv4
    QString rangeEnd;           // Range: last dotted IPv4
    QStringList members;        // Group: member ids
    int sp0 = -1, sp1 = -1;     // TCP/UDP source range
    int dp0 = -1, dp1 = -1;     // TCP/UDP dest range
    int icmpType = -1;
    int mark = -1;              // TagService
    bool placeholder = false;   // needs user completion (e.g. unresolved nft set)
    QString hint;               // what is missing
};

// ---------------------------------------------------------------------------
// Firewall interface (needs completion when address is unknown)
// ---------------------------------------------------------------------------
struct IfaceInfo
{
    QString name;               // kernel interface name from iifname/oifname
    QString label;
    QString address;            // empty -> user must supply
    QString netmask;
    int securityLevel = 0;
    bool dynamic = false;
    bool unnumbered = false;
    bool bridgePort = false;
    bool selected = true;       // include this interface in the firewall export
    QString kind;               // from "ip a": ethernet/loopback/tunnel/bridge/vlan/other
    bool placeholder() const { return address.isEmpty() && !dynamic && !unnumbered && !bridgePort; }
};

// ---------------------------------------------------------------------------
// Route from "ip route" output
// ---------------------------------------------------------------------------
struct RouteEntry
{
    QString dst;                // CIDR; "default" or bare IP allowed
    QString gateway;            // empty for connected ("scope link") routes
    QString dev;                // outgoing interface name
    QString raw;                // original line
};


// ---------------------------------------------------------------------------
// Whole import project
// ---------------------------------------------------------------------------
class Model
{
public:
    QString fwName = "imported-firewall";
    QString platform = "nftables";
    // must be one of the fork's nftables supported_os (linux24, linux317,
    // openwrt) - anything else fails with "Support module for <os> is not
    // available" at compile time
    QString hostOs = "openwrt";
    QString fwComment;
    // stable-sort Policy/NAT rules so rules with the same comment end up
    // adjacent in the exported .fwb (original order kept within a comment)
    bool groupRulesByComment = true;

    QList<NftRule> rules;
    QList<FwObject> objects;
    QList<IfaceInfo> ifaces;
    QList<RouteEntry> routes;   // from "ip route" output

    // id helpers ------------------------------------------------------------
    QString newId();
    QString uniqueId(const QString &prefix);

    // object helpers ---------------------------------------------------------
    QString findOrCreateIPv4(const QString &addr, const QString &netmask,
                             const QString &setName = QString());
    QString findOrCreateTCP(const QString &proto, int dp0, int dp1, int sp0, int sp1);
    QString findOrCreateICMP(int type);
    QString findOrCreateRange(const QString &start, const QString &end);
    QString findOrCreateTag(int mark);
    QString findOrCreateGroup(const QStringList &memberIds, const QString &suggestedName);

    // interface helpers -------------------------------------------------------
    IfaceInfo &iface(const QString &name);
    int ifaceIndex(const QString &name) const;

    // diagnostics -------------------------------------------------------------
    QStringList issues() const;   // human readable list of missing information
    int issueCount() const { return issues().size(); }
    bool hasNatRules() const;
    bool hasMangleRules() const;
    bool hasFilterRules() const;
    bool hasRoutes() const { return !routes.isEmpty(); }

};

#endif // MODEL_H
