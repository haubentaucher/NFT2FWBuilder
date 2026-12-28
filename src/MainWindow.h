/*
 * NFT2FWBuilder - MainWindow.h
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include "model.h"

class QTreeWidget;
class QTableWidget;
class QTableWidgetItem;
class QPlainTextEdit;
class QTabWidget;
class QLineEdit;
class QSpinBox;
class QCheckBox;
class QComboBox;

class MainWindow : public QMainWindow
{
    Q_OBJECT
public:
    MainWindow();

private slots:
    void openImport();
    void exportFwb();
    void firewallProperties();
    void issueDoubleClicked(int row, int column);
    void refreshIssues();
    void editInterface();
    void editObject();
    void updateSelectedDetail();
    void ifaceItemChanged(QTableWidgetItem *item);

private:
    void buildUi();
    void loadModelToUi();
    void loadRulesTree();
    void loadInterfacesTab();
    void loadObjectsTab();

    Model m_model;
    QString m_rulesetPath;
    QString m_ipAPath;
    QString m_ipRoutePath;

    QTreeWidget *m_rulesTree = nullptr;
    QPlainTextEdit *m_detail = nullptr;
    QTableWidget *m_issues = nullptr;
    QTabWidget *m_tabs = nullptr;
    QTableWidget *m_ifaceTable = nullptr;
    QTableWidget *m_objTable = nullptr;
    bool m_loadingUi = false;
};

#endif // MAINWINDOW_H
