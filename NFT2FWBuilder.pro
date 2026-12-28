# NFT2FWBuilder - Qt5 project file
#
# SPDX-License-Identifier: GPL-2.0-or-later

QT += core gui widgets
CONFIG += c++17
TEMPLATE = app
TARGET = NFT2FWBuilder

SOURCES += \
    src/main.cpp \
    src/model.cpp \
    src/NftParser.cpp \
    src/IpConfigParser.cpp \
    src/FwbExporter.cpp \
    src/MainWindow.cpp

HEADERS += \
    src/model.h \
    src/NftParser.h \
    src/IpConfigParser.h \
    src/FwbExporter.h \
    src/MainWindow.h
