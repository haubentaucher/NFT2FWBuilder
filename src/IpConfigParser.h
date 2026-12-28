/*
 * NFT2FWBuilder - IpConfigParser.h
 * Parser for "ip a" and "ip route" output.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef IPCONFIGPARSER_H
#define IPCONFIGPARSER_H

#include <QString>
#include <QStringList>

class Model;

class IpConfigParser
{
public:
    // Parse the output of "ip a" (or "ip addr show"): fills interface
    // addresses, netmasks, kinds and default security levels in the model.
    // Returns the number of interfaces parsed.
    int parseAddr(const QString &text, Model &model, QStringList &errors);

    // Parse the output of "ip route": fills model.routes.
    // Returns the number of routes parsed.
    int parseRoutes(const QString &text, Model &model, QStringList &errors);
};

#endif // IPCONFIGPARSER_H
