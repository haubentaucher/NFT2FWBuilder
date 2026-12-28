/*
 * NFT2FWBuilder - FwbExporter.h
 * Serializes a Model into a fwbuilder (.fwb) XML data file targeting the
 * nftables backend of haubentaucher/fwbuilder.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef FWBEXPORTER_H
#define FWBEXPORTER_H

#include "model.h"

#include <QHash>

class FwbExporter
{
public:
    // Returns the complete .fwb document text.
    QString exportFwb(const Model &model, const QString &fwNameOverride = QString());

private:
    QString esc(const QString &s) const;
    QString cidrToNetmask(const QString &addrWithOrWithoutCidr,
                          QString &bareAddr) const;
    void writeLibrary(QString &out, const Model &m) const;
    void writeObjects(QString &out, const Model &m) const;
    void writeFirewall(QString &out, const Model &m) const;
    void writePolicy(QString &out, const Model &m, const QString &rsName,
                     const QString &table, bool topRuleSet) const;
    void writeNat(QString &out, const Model &m) const;
    void writeRouting(QString &out, const Model &m) const;
    QString srcOrDstRefs(const Model &m, const QStringList &items, bool any,
                         bool &neg) const;
    QString srvRefs(const Model &m, const NftRule &r) const;
    // Stable fwbuilder object id for a selected interface ("" if the
    // interface is not exported). Filled by writeFirewall.
    QString ifaceId(const QString &name) const;
    void buildIfaceIds(const Model &m) const;
    static const char *actionToFwb(const QString &a);

    mutable QHash<QString, QString> m_ifaceIds;
};

#endif // FWBEXPORTER_H
