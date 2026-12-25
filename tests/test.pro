# NFT2FWBuilder headless import/export test
QT += core
CONFIG += c++17 console
TEMPLATE = app
TARGET = nft2fwbtest

SOURCES += test_import.cpp \
    ../src/model.cpp \
    ../src/NftParser.cpp \
    ../src/FwbExporter.cpp

HEADERS += ../src/model.h \
    ../src/NftParser.h \
    ../src/FwbExporter.h
