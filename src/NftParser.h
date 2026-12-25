/*
 * NFT2FWBuilder - NftParser.h
 * Line based parser for nftables rulesets (flat "nft list ruleset" style and
 * plain "nft -f" file style).
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef NFTPARSER_H
#define NFTPARSER_H

#include "model.h"

class NftParser
{
public:
    // Parses the text and fills the model. Returns the number of rules that
    // were recognized (even partially).
    int parse(const QString &text, Model &model, QStringList &errors);

private:
    void parseRuleLine(const QString &line, const QString &table,
                       const QString &chain, int &pos, Model &model,
                       QStringList &errors);
};

#endif // NFTPARSER_H
