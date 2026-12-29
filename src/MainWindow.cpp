/*
 * NFT2FWBuilder - MainWindow.cpp
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "MainWindow.h"

#include <QAction>
#include <QApplication>
#include <QBrush>
#include <QCheckBox>
#include <QColor>
#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QGridLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMenuBar>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QSpinBox>
#include <QSplitter>
#include <QStyle>
#include <QTabWidget>
#include <QTableWidget>
#include <QToolButton>
#include <QTreeWidget>
#include <QTreeWidgetItem>
#include <QVBoxLayout>

#include "FwbExporter.h"
#include "IpConfigParser.h"
#include "NftParser.h"

MainWindow::MainWindow()
{
    buildUi();
    setWindowTitle(tr("NFT2FWBuilder"));
    resize(1100, 700);
    refreshIssues();
}

void MainWindow::buildUi()
{
    QMenu *fileMenu = menuBar()->addMenu(tr("&File"));
    QAction *openAct = fileMenu->addAction(tr("&Import..."));
    openAct->setShortcut(QKeySequence::Open);
    connect(openAct, &QAction::triggered, this, &MainWindow::openImport);
    QAction *fwAct = fileMenu->addAction(tr("Firewall &properties..."));
    connect(fwAct, &QAction::triggered, this, &MainWindow::firewallProperties);
    QAction *exportAct = fileMenu->addAction(tr("&Export fwbuilder file..."));
    exportAct->setShortcut(QKeySequence::Save);
    connect(exportAct, &QAction::triggered, this, &MainWindow::exportFwb);
    fileMenu->addSeparator();
    QAction *quitAct = fileMenu->addAction(tr("E&xit"));
    connect(quitAct, &QAction::triggered, qApp, &QApplication::quit);

    QSplitter *split = new QSplitter(Qt::Horizontal, this);
    setCentralWidget(split);

    m_rulesTree = new QTreeWidget(split);
    m_rulesTree->setHeaderLabels({tr("Table"), tr("Chain"), tr("Rule"), tr("Action")});
    m_rulesTree->setRootIsDecorated(true);
    connect(m_rulesTree, &QTreeWidget::itemSelectionChanged,
            this, &MainWindow::updateSelectedDetail);

    m_detail = new QPlainTextEdit(split);
    m_detail->setReadOnly(true);

    m_tabs = new QTabWidget(split);
    split->setStretchFactor(0, 3);
    split->setStretchFactor(2, 2);

    // Issues tab ---------------------------------------------------------------
    QWidget *issuesPage = new QWidget;
    QVBoxLayout *il = new QVBoxLayout(issuesPage);
    il->addWidget(new QLabel(tr("Missing information. Double click a row to fix it:")));
    m_issues = new QTableWidget(issuesPage);
    m_issues->setColumnCount(2);
    m_issues->setHorizontalHeaderLabels({tr("Item"), tr("What is missing")});
    m_issues->horizontalHeader()->setStretchLastSection(true);
    m_issues->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_issues->setSelectionBehavior(QAbstractItemView::SelectRows);
    connect(m_issues, &QTableWidget::cellDoubleClicked,
            this, &MainWindow::issueDoubleClicked);
    il->addWidget(m_issues);
    m_tabs->addTab(issuesPage, tr("Issues"));

    // Interfaces tab -------------------------------------------------------------
    QWidget *ifacePage = new QWidget;
    QVBoxLayout *fl = new QVBoxLayout(ifacePage);
    fl->addWidget(new QLabel(tr(
        "Interfaces found in the ruleset and in the \"ip a\" output. "
        "Tick the ones that belong to the firewall; \"ip a\" shows more "
        "interfaces than the ruleset references.")));
    m_ifaceTable = new QTableWidget(ifacePage);
    m_ifaceTable->setColumnCount(7);
    m_ifaceTable->setHorizontalHeaderLabels(
        {tr("Use"), tr("Name"), tr("Kind"), tr("Address"), tr("Netmask"),
         tr("Security level"), tr("Flags")});
    m_ifaceTable->horizontalHeader()->setStretchLastSection(true);
    m_ifaceTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    connect(m_ifaceTable, &QTableWidget::cellDoubleClicked,
            this, [this](int, int) { editInterface(); });
    connect(m_ifaceTable, &QTableWidget::itemChanged,
            this, &MainWindow::ifaceItemChanged);
    fl->addWidget(m_ifaceTable);
    m_tabs->addTab(ifacePage, tr("Interfaces"));

    // Objects tab --------------------------------------------------------------
    QWidget *objPage = new QWidget;
    QVBoxLayout *ol = new QVBoxLayout(objPage);
    ol->addWidget(new QLabel(tr(
        "Objects created from the ruleset. Named nft sets appear as "
        "placeholders and must be completed here.")));
    m_objTable = new QTableWidget(objPage);
    m_objTable->setColumnCount(4);
    m_objTable->setHorizontalHeaderLabels(
        {tr("Name"), tr("Type"), tr("Address"), tr("Needs input")});
    m_objTable->horizontalHeader()->setStretchLastSection(true);
    m_objTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    connect(m_objTable, &QTableWidget::cellDoubleClicked,
            this, [this](int, int) { editObject(); });
    ol->addWidget(m_objTable);
    m_tabs->addTab(objPage, tr("Objects"));

    // Never let the splitter collapse the tab area to zero width: without a
    // minimum the tabs pane can disappear entirely on smaller windows and
    // users cannot reach the Issues/Interfaces/Objects tabs at all.
    m_tabs->setMinimumWidth(340);
    m_detail->setMinimumWidth(220);
    m_rulesTree->setMinimumWidth(260);

    QList<int> sizes{400, 340, 420};
    split->setSizes(sizes);
}

void MainWindow::openImport()
{
    QDialog d(this);
    d.setWindowTitle(tr("Import sources"));
    QGridLayout *grid = new QGridLayout(&d);

    auto addRow = [&](int row, const QString &label, QLineEdit *edit) {
        grid->addWidget(new QLabel(label, &d), row, 0);
        edit->setMinimumWidth(360);
        grid->addWidget(edit, row, 1);
        QToolButton *browse = new QToolButton(&d);
        browse->setIcon(style()->standardIcon(QStyle::SP_DirOpenIcon));
        browse->setToolTip(tr("Browse..."));
        grid->addWidget(browse, row, 2);
        connect(browse, &QToolButton::clicked, this, [&d, edit]() {
            QString fn = QFileDialog::getOpenFileName(&d, tr("Select file"),
                                                     edit->text());
            if (!fn.isEmpty())
                edit->setText(fn);
        });
    };

    QLineEdit *ruleset = new QLineEdit(m_rulesetPath, &d);
    QLineEdit *ipA = new QLineEdit(m_ipAPath, &d);
    QLineEdit *ipRoute = new QLineEdit(m_ipRoutePath, &d);
    addRow(0, tr("nftables ruleset:"), ruleset);
    addRow(1, tr("\"ip a\" output:"), ipA);
    addRow(2, tr("\"ip route\" output:"), ipRoute);
    QLabel *hint = new QLabel(
        tr("The ruleset is required; the other two files are optional and "
           "fill in interface addresses and the routing table."), &d);
    hint->setWordWrap(true);
    grid->addWidget(hint, 3, 0, 1, 3);
    QDialogButtonBox *bb = new QDialogButtonBox(QDialogButtonBox::Ok |
                                               QDialogButtonBox::Cancel, &d);
    connect(bb, &QDialogButtonBox::accepted, &d, &QDialog::accept);
    connect(bb, &QDialogButtonBox::rejected, &d, &QDialog::reject);
    grid->addWidget(bb, 4, 0, 1, 3);
    if (d.exec() != QDialog::Accepted)
        return;
    if (ruleset->text().trimmed().isEmpty()) {
        QMessageBox::information(this, tr("Import"), tr("No ruleset file given."));
        return;
    }
    m_rulesetPath = ruleset->text().trimmed();
    m_ipAPath = ipA->text().trimmed();
    m_ipRoutePath = ipRoute->text().trimmed();

    auto readFile = [this](const QString &fn, QString *text) -> bool {
        QFile f(fn);
        if (!f.open(QIODevice::ReadOnly | QIODevice::Text)) {
            QMessageBox::warning(this, tr("Error"),
                                 tr("Cannot open %1").arg(fn));
            return false;
        }
        *text = QString::fromUtf8(f.readAll());
        f.close();
        return true;
    };

    QString text;
    if (!readFile(m_rulesetPath, &text))
        return;
    m_model = Model();
    m_model.fwName = QFileInfo(m_rulesetPath).completeBaseName();
    QStringList errors;

    // "ip a" first: the chain-copy merge inside the parser undoes the
    // fwbuilder compiler's address substitutions and needs the firewall's
    // own interface addresses.
    int ifacesWithAddr = 0;
    if (!m_ipAPath.isEmpty()) {
        QString ipText;
        if (!readFile(m_ipAPath, &ipText))
            return;
        QStringList ipErrors;
        ifacesWithAddr = IpConfigParser().parseAddr(ipText, m_model, ipErrors);
        errors += ipErrors;
    }
    int n = NftParser().parse(text, m_model, errors);

    int routeCount = 0;
    if (!m_ipRoutePath.isEmpty()) {
        QString rText;
        if (!readFile(m_ipRoutePath, &rText))
            return;
        QStringList rErrors;
        routeCount = IpConfigParser().parseRoutes(rText, m_model, rErrors);
        errors += rErrors;
    }
    loadModelToUi();
    QMessageBox::information(this, tr("Import"),
        tr("Imported %1 rule(s), %2 interface address(es), %3 route(s).\n\n"
           "Notes:\n%4")
            .arg(n)
            .arg(ifacesWithAddr)
            .arg(routeCount)
            .arg(errors.isEmpty() ? tr("(none)") : errors.join("\n")));
}

void MainWindow::firewallProperties()
{
    QDialog d(this);
    d.setWindowTitle(tr("Firewall properties"));
    QFormLayout *form = new QFormLayout(&d);
    QLineEdit *name = new QLineEdit(m_model.fwName, &d);
    QComboBox *hostOs = new QComboBox(&d);
    hostOs->addItems({"linux", "linux24", "openwrt", "debian", "suse"});
    hostOs->setCurrentText(m_model.hostOs);
    QLineEdit *comment = new QLineEdit(m_model.fwComment, &d);
    QCheckBox *groupCmt = new QCheckBox(
        tr("Group rules with identical comments together (Policy/NAT)"), &d);
    groupCmt->setChecked(m_model.groupRulesByComment);
    groupCmt->setToolTip(tr("Stable sort by rule comment; uncommented rules "
                             "stay at the end. Warning: reordering rules can "
                             "change shadowing behavior."));
    form->addRow(tr("Firewall name:"), name);
    form->addRow(tr("Host OS:"), hostOs);
    form->addRow(tr("Comment:"), comment);
    form->addRow(tr("Rule order:"), groupCmt);
    QDialogButtonBox *bb = new QDialogButtonBox(QDialogButtonBox::Ok |
                                               QDialogButtonBox::Cancel, &d);
    connect(bb, &QDialogButtonBox::accepted, &d, &QDialog::accept);
    connect(bb, &QDialogButtonBox::rejected, &d, &QDialog::reject);
    form->addRow(bb);
    if (d.exec() == QDialog::Accepted) {
        m_model.fwName = name->text();
        m_model.hostOs = hostOs->currentText();
        m_model.fwComment = comment->text();
        m_model.groupRulesByComment = groupCmt->isChecked();
        refreshIssues();
    }
}

void MainWindow::exportFwb()
{
    if (m_model.rules.isEmpty()) {
        QMessageBox::information(this, tr("Nothing to export"),
                                 tr("Open a ruleset first."));
        return;
    }
    if (!m_model.issues().isEmpty()) {
        if (QMessageBox::question(this, tr("Incomplete data"),
                                 tr("Some information is still missing (check the "
                                    "Issues and Interfaces tabs - firewall "
                                    "properties alone are not enough). "
                                    "Export anyway?")) != QMessageBox::Yes)
            return;
    }
    QString fn = QFileDialog::getSaveFileName(this, tr("Export fwbuilder file"),
                                              m_model.fwName + ".fwb",
                                              tr("fwbuilder files (*.fwb)"));
    if (fn.isEmpty())
        return;
    FwbExporter ex;
    QString xml = ex.exportFwb(m_model);
    QFile f(fn);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate | QIODevice::Text)) {
        QMessageBox::warning(this, tr("Error"), tr("Cannot write %1").arg(fn));
        return;
    }
    f.write(xml.toUtf8());
    f.close();
    QMessageBox::information(this, tr("Export"), tr("Written to %1").arg(fn));
}

void MainWindow::updateSelectedDetail()
{
    QList<QTreeWidgetItem *> sel = m_rulesTree->selectedItems();
    if (sel.isEmpty())
        return;
    QVariant v = sel.first()->data(0, Qt::UserRole);
    if (!v.isValid())
        return;
    int idx = v.toInt();
    if (idx < 0 || idx >= m_model.rules.size())
        return;
    const NftRule &r = m_model.rules[idx];
    QString t;
    t += tr("Raw:    %1\n").arg(r.raw);
    t += tr("Table:  %1   Chain: %2\n").arg(r.table, r.chain);
    t += tr("Action: %1\n").arg(r.action);
    if (!r.direction.isEmpty())
        t += tr("Direction: %1 (reconstructed from chain copies)\n").arg(r.direction);
    if (!r.srcAddrs.isEmpty()) t += tr("Src:    %1%2\n").arg(r.negSrc ? "!" : "").arg(r.srcAddrs.join(", "));
    if (!r.dstAddrs.isEmpty()) t += tr("Dst:    %1%2\n").arg(r.negDst ? "!" : "").arg(r.dstAddrs.join(", "));
    if (!r.proto.isEmpty())    t += tr("Proto:  %1\n").arg(r.proto);
    if (!r.dports.isEmpty())  t += tr("DPorts: %1\n").arg(r.dports.join(", "));
    if (!r.sports.isEmpty())  t += tr("SPorts: %1\n").arg(r.sports.join(", "));
    if (!r.iifname.isEmpty()) t += tr("In:     %1\n").arg(r.iifname);
    if (!r.oifname.isEmpty()) t += tr("Out:    %1\n").arg(r.oifname);
    if (r.markMatch >= 0)     t += tr("Mark match: %1\n").arg(r.markMatch);
    if (r.markSet >= 0)       t += tr("Mark set: %1 (conn: %2)\n").arg(r.markSet).arg(r.markConn);
    if (!r.comment.isEmpty()) t += tr("Comment: %1\n").arg(r.comment);
    if (!r.unknownTokens.isEmpty()) t += tr("Unmapped tokens: %1\n").arg(r.unknownTokens.join(", "));
    m_detail->setPlainText(t);
}

void MainWindow::loadModelToUi()
{
    loadRulesTree();
    loadInterfacesTab();
    loadObjectsTab();
    refreshIssues();
}

void MainWindow::loadRulesTree()
{
    m_rulesTree->clear();
    for (int i = 0; i < m_model.rules.size(); ++i) {
        const NftRule &r = m_model.rules[i];
        QTreeWidgetItem *item = new QTreeWidgetItem(
            {r.table, r.chain, r.raw.left(80), r.action});
        item->setData(0, Qt::UserRole, i);
        if (!r.parsed || !r.unknownTokens.isEmpty()) {
            for (int c = 0; c < 4; ++c)
                item->setForeground(c, QBrush(QColor(Qt::darkYellow)));
        }
        m_rulesTree->addTopLevelItem(item);
    }
    m_rulesTree->resizeColumnToContents(0);
    m_rulesTree->resizeColumnToContents(1);
    m_rulesTree->resizeColumnToContents(3);
}

void MainWindow::loadInterfacesTab()
{
    m_loadingUi = true;
    m_ifaceTable->setRowCount(m_model.ifaces.size());
    for (int i = 0; i < m_model.ifaces.size(); ++i) {
        const IfaceInfo &f = m_model.ifaces[i];
        QTableWidgetItem *use = new QTableWidgetItem;
        use->setFlags(Qt::ItemIsUserCheckable | Qt::ItemIsEnabled |
                      Qt::ItemIsSelectable);
        use->setCheckState(f.selected ? Qt::Checked : Qt::Unchecked);
        use->setToolTip(tr("Include this interface in the firewall"));
        m_ifaceTable->setItem(i, 0, use);
        m_ifaceTable->setItem(i, 1, new QTableWidgetItem(f.name));
        m_ifaceTable->setItem(i, 2, new QTableWidgetItem(f.kind));
        m_ifaceTable->setItem(i, 3, new QTableWidgetItem(f.address));
        m_ifaceTable->setItem(i, 4, new QTableWidgetItem(f.netmask));
        m_ifaceTable->setItem(i, 5,
            new QTableWidgetItem(QString::number(f.securityLevel)));
        QString flags;
        if (f.dynamic) flags += "dyn ";
        if (f.unnumbered) flags += "unnum ";
        if (f.bridgePort) flags += "bridge";
        m_ifaceTable->setItem(i, 6, new QTableWidgetItem(flags.trimmed()));
    }
    m_loadingUi = false;
}

void MainWindow::ifaceItemChanged(QTableWidgetItem *item)
{
    if (m_loadingUi)
        return;
    if (!item || item->column() != 0)
        return;
    const int row = item->row();
    if (row < 0 || row >= m_model.ifaces.size())
        return;
    m_model.ifaces[row].selected = (item->checkState() == Qt::Checked);
    refreshIssues();
}

static QString typeToString(FwObject::Type t)
{
    switch (t) {
    case FwObject::IPv4: return "IPv4";
    case FwObject::Network: return "Network";
    case FwObject::Range: return "Address Range";
    case FwObject::Group: return "Group";
    case FwObject::TCPService: return "TCP";
    case FwObject::UDPService: return "UDP";
    case FwObject::ICMPService: return "ICMP";
    case FwObject::TagService: return "Tag";
    }
    return "?";
}

void MainWindow::loadObjectsTab()
{
    m_objTable->setRowCount(m_model.objects.size());
    for (int i = 0; i < m_model.objects.size(); ++i) {
        const FwObject &o = m_model.objects[i];
        m_objTable->setItem(i, 0, new QTableWidgetItem(o.name));
        m_objTable->setItem(i, 1, new QTableWidgetItem(typeToString(o.type)));
        QString addr = o.address;
        if (o.type == FwObject::Range)
            addr = o.rangeStart + "-" + o.rangeEnd;
        if ((o.type == FwObject::TCPService || o.type == FwObject::UDPService) &&
            o.dp0 >= 0 && o.dp0 == o.dp1)
            addr = QString("dport %1").arg(o.dp0);
        m_objTable->setItem(i, 2, new QTableWidgetItem(addr));
        m_objTable->setItem(i, 3, new QTableWidgetItem(o.placeholder ? tr("yes") : ""));
    }
}

void MainWindow::refreshIssues()
{
    QStringList is = m_model.issues();
    m_issues->setRowCount(is.size());
    for (int i = 0; i < is.size(); ++i) {
        QStringList parts = is[i].split(':', Qt::KeepEmptyParts);
        if (parts.size() >= 2)
            m_issues->setItem(i, 0, new QTableWidgetItem(parts.takeFirst().trimmed()));
        else
            m_issues->setItem(i, 0, new QTableWidgetItem(is[i].section(' ', 0, 0)));
        m_issues->setItem(i, 1, new QTableWidgetItem(parts.join(':').trimmed()));
        // find where to jump
        QString firstWord = is[i];
        for (int k = 0; k < m_model.ifaces.size(); ++k) {
            if (is[i].contains("'" + m_model.ifaces[k].name + "'"))
                m_issues->item(i, 0)->setData(Qt::UserRole,
                        QVariantList{QVariant("iface"), QVariant(k)});
        }
        for (int k = 0; k < m_model.objects.size(); ++k) {
            if (is[i].contains("'" + m_model.objects[k].name + "'"))
                m_issues->item(i, 0)->setData(Qt::UserRole,
                        QVariantList{QVariant("obj"), QVariant(k)});
        }
        m_issues->item(i, 1)->setData(Qt::UserRole, m_issues->item(i, 0)->data(Qt::UserRole));
    }
}

void MainWindow::issueDoubleClicked(int row, int)
{
    QVariant v = m_issues->item(row, 0)->data(Qt::UserRole);
    if (!v.isValid())
        return;
    QVariantList l = v.toList();
    if (l.size() != 2)
        return;
    if (l[0].toString() == "iface") {
        m_tabs->setCurrentIndex(1);
        m_ifaceTable->selectRow(l[1].toInt());
        editInterface();
    } else {
        m_tabs->setCurrentIndex(2);
        m_objTable->selectRow(l[1].toInt());
        editObject();
    }
}

void MainWindow::editInterface()
{
    int row = m_ifaceTable->currentRow();
    if (row < 0 || row >= m_model.ifaces.size())
        return;
    IfaceInfo &f = m_model.ifaces[row];

    QDialog d(this);
    d.setWindowTitle(tr("Edit interface %1").arg(f.name));
    QFormLayout *form = new QFormLayout(&d);
    QLineEdit *name = new QLineEdit(f.name, &d);
    QLineEdit *label = new QLineEdit(f.label, &d);
    QLineEdit *addr = new QLineEdit(f.address, &d);
    QLineEdit *mask = new QLineEdit(f.netmask.isEmpty() ? "255.255.255.0" : f.netmask, &d);
    QSpinBox *sec = new QSpinBox(&d);
    sec->setRange(0, 100);
    sec->setValue(f.securityLevel);
    QCheckBox *dyn = new QCheckBox(tr("dynamic (DHCP)"), &d);
    dyn->setChecked(f.dynamic);
    QCheckBox *unnum = new QCheckBox(tr("unnumbered"), &d);
    unnum->setChecked(f.unnumbered);
    QCheckBox *bridge = new QCheckBox(tr("bridge port"), &d);
    bridge->setChecked(f.bridgePort);
    QCheckBox *use = new QCheckBox(tr("use for firewall"), &d);
    use->setChecked(f.selected);
    form->addRow(tr("Interface name:"), name);
    form->addRow(tr("Label:"), label);
    form->addRow(tr("IPv4 address:"), addr);
    form->addRow(tr("Netmask:"), mask);
    form->addRow(tr("Security level (0-100):"), sec);
    form->addRow(QString(), dyn);
    form->addRow(QString(), unnum);
    form->addRow(QString(), bridge);
    form->addRow(QString(), use);
    QDialogButtonBox *bb = new QDialogButtonBox(QDialogButtonBox::Ok |
                                               QDialogButtonBox::Cancel, &d);
    connect(bb, &QDialogButtonBox::accepted, &d, &QDialog::accept);
    connect(bb, &QDialogButtonBox::rejected, &d, &QDialog::reject);
    form->addRow(bb);
    if (d.exec() == QDialog::Accepted) {
        f.name = name->text();
        f.label = label->text();
        f.address = addr->text();
        f.netmask = mask->text();
        f.securityLevel = sec->value();
        f.dynamic = dyn->isChecked();
        f.unnumbered = unnum->isChecked();
        f.bridgePort = bridge->isChecked();
        f.selected = use->isChecked();
        loadModelToUi();
    }
}

void MainWindow::editObject()
{
    int row = m_objTable->currentRow();
    if (row < 0 || row >= m_model.objects.size())
        return;
    FwObject &o = m_model.objects[row];
    if (o.type != FwObject::IPv4 && o.type != FwObject::Network)
        return; // services need no completion

    QDialog d(this);
    d.setWindowTitle(tr("Edit object %1").arg(o.name));
    QFormLayout *form = new QFormLayout(&d);
    QLineEdit *name = new QLineEdit(o.name, &d);
    QLineEdit *addr = new QLineEdit(o.address, &d);
    QLineEdit *mask = new QLineEdit(o.netmask, &d);
    form->addRow(tr("Name:"), name);
    form->addRow(tr("Address:"), addr);
    form->addRow(tr("Netmask:"), mask);
    QDialogButtonBox *bb = new QDialogButtonBox(QDialogButtonBox::Ok |
                                               QDialogButtonBox::Cancel, &d);
    connect(bb, &QDialogButtonBox::accepted, &d, &QDialog::accept);
    connect(bb, &QDialogButtonBox::rejected, &d, &QDialog::reject);
    form->addRow(bb);
    if (d.exec() == QDialog::Accepted) {
        o.name = name->text();
        o.address = addr->text();
        o.netmask = mask->text();
        if (o.address.startsWith("set:")) {
            // completed: rewrite to a real address bookkeeping
            o.address = o.address.mid(4); // keep original set name as object name
        }
        o.placeholder = o.address.isEmpty();
        loadModelToUi();
    }
}
