/*
 * NFT2FWBuilder - main.cpp
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <QApplication>
#include "MainWindow.h"

int main(int argc, char **argv)
{
    QApplication app(argc, argv);
    app.setApplicationName("NFT2FWBuilder");
    app.setOrganizationName("NFT2FWBuilder");
    MainWindow w;
    w.show();
    return app.exec();
}
