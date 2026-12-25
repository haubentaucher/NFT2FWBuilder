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
    void openRuleset();
    void exportFwb();
    void firewallProperties();
    void ruleSelected();
    void issueDoubleClicked(int row, int column);
    void refreshIssues();
    void editInterface();
    void editObject();
    void updateSelectedDetail();

private:
    void buildUi();
    void loadModelToUi();
    void loadRulesTree();
    void loadInterfacesTab();
    void loadObjectsTab();

    Model m_model;
    QString m_openFile;

    QTreeWidget *m_rulesTree = nullptr;
    QPlainTextEdit *m_detail = nullptr;
    QTableWidget *m_issues = nullptr;
    QTabWidget *m_tabs = nullptr;
    QTableWidget *m_ifaceTable = nullptr;
    QTableWidget *m_objTable = nullptr;
};

#endif // MAINWINDOW_H
