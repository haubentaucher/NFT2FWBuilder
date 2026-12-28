# NFT2FWBuilder headless import/export test
QT += core
CONFIG += c++17 console
TEMPLATE = app
TARGET = nft2fwbtest

SOURCES += test_import.cpp \
    ../src/model.cpp \
    ../src/NftParser.cpp \
    ../src/IpConfigParser.cpp \
    ../src/FwbExporter.cpp

HEADERS += ../src/model.h \
    ../src/NftParser.h \
    ../src/IpConfigParser.h \
    ../src/FwbExporter.h
