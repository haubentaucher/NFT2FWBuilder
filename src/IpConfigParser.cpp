/*
 * NFT2FWBuilder - IpConfigParser.cpp
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "IpConfigParser.h"

#include <QRegularExpression>

#include "model.h"

static QString prefixToNetmask(int bits)
{
    quint32 mask = (bits <= 0) ? 0u : (0xFFFFFFFFu << (32 - bits));
    return QString("%1.%2.%3.%4")
        .arg((mask >> 24) & 255).arg((mask >> 16) & 255)
        .arg((mask >> 8) & 255).arg(mask & 255);
}

int IpConfigParser::parseAddr(const QString &text, Model &model,
                              QStringList &errors)
{
    Q_UNUSED(errors)
    static QRegularExpression ifaceRe("^\\s*(\\d+):\\s*([\\w.+-]+)(@\\S+)?:");
    static QRegularExpression inetRe("^\\s*inet\\s+(\\d{1,3}(?:\\.\\d{1,3}){3})/(\\d{1,2})");
    static QRegularExpression linkRe("^\\s*link/(\\w+)");

    QString curIface;
    int found = 0;
    const QStringList lines = text.split('\n');
    for (const QString &line : lines) {
        auto im = ifaceRe.match(line);
        if (im.hasMatch()) {
            curIface = im.captured(2);
            IfaceInfo &f = model.iface(curIface);
            if (f.label.isEmpty())
                f.label = f.name;
            continue;
        }
        if (curIface.isEmpty())
            continue;
        auto lm = linkRe.match(line);
        if (lm.hasMatch()) {
            IfaceInfo &f = model.iface(curIface);
            const QString kind = lm.captured(1);
            if (kind == "ether") {
                f.kind = "ethernet";
            } else if (kind == "loopback") {
                f.kind = "loopback";
                f.securityLevel = 100;     // trusted
            } else if (kind == "none") {
                // tun/tap/wireguard have no link-layer header
                f.kind = "tunnel";
                f.unnumbered = true;
            } else {
                f.kind = kind;
            }
            continue;
        }
        auto am = inetRe.match(line);
        if (am.hasMatch()) {
            IfaceInfo &f = model.iface(curIface);
            if (f.address.isEmpty()) {
                f.address = am.captured(1);
                f.netmask = prefixToNetmask(am.captured(2).toInt());
                ++found;
            }
            continue;
        }
    }
    // interfaces the ruleset references keep their selection; "ip a" knows
    // about more interfaces (loopback, extra bridges, ...) - select
    // everything that carries an IPv4 address or is a tunnel by default,
    // the user can deselect in the Interfaces tab.
    for (IfaceInfo &f : model.ifaces) {
        if (f.kind.isEmpty())
            f.kind = "other";
    }
    return found;
}

int IpConfigParser::parseRoutes(const QString &text, Model &model,
                                QStringList &errors)
{
    Q_UNUSED(errors)
    int found = 0;
    const QStringList lines = text.split('\n');
    for (QString line : lines) {
        line = line.trimmed();
        if (line.isEmpty() || line.startsWith('#'))
            continue;
        // only "ip route" style lines: first token is default/addr
        const QString first = line.section(' ', 0, 0);
        if (first != "default" && !first.contains('.'))
            continue;
        RouteEntry r;
        r.raw = line;
        if (first == "default" || first == "0.0.0.0/0") {
            // both spellings mean the default route; the exporter maps
            // "default" to Any (sysid0) instead of a literal 0.0.0.0/0 object
            r.dst = "default";
        } else if (!first.contains('/')) {
            // "203.0.113.1 dev eth0" - host route
            r.dst = first + "/32";
        } else {
            r.dst = first;
        }
        // tokens
        const QStringList toks = line.split(QRegularExpression("\\s+"),
                                             Qt::SkipEmptyParts);
        for (int i = 1; i + 1 < toks.size(); ++i) {
            if (toks[i] == "via")
                r.gateway = toks[i + 1];
            else if (toks[i] == "dev")
                r.dev = toks[i + 1];
        }
        model.routes.append(r);
        ++found;
    }
    return found;
}
