// Copyright (c) 2026 The Litecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Test executable only. Never link the scripted approvals into litecoin-qt.
#include <QApplication>
#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QFile>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QSettings>
#include <QSpinBox>
#include <QTimer>

namespace {
QString Path(const QString& name)
{
    return QDir(qEnvironmentVariable("LTC_PQ_GUI_TEST")).filePath(name);
}

void Save(const QString& name, const QString& text)
{
    QFile file(Path(name));
    if (!file.open(QIODevice::WriteOnly)) qFatal("Could not save result");
    file.write(text.toUtf8());
}

/** Exercise the real wallet view, unlock prompts and confirmation dialog. */
void Step()
{
    static int stage{0};
    if (stage == 10) return;
    QTimer::singleShot(200, Step);
    auto* active = QApplication::activeModalWidget();
    if (stage == 0) {
        for (auto* widget : QApplication::allWidgets()) {
            if (widget->objectName() == "openRegtestPQ" && widget->isEnabled()) {
                ++stage;
                qobject_cast<QPushButton*>(widget)->click();
                return;
            }
        }
        return;
    }
    if (!active) return;
    if (stage == 2 || stage == 8 || stage == 12) {
        if (auto* field = active->findChild<QLineEdit*>("passEdit1")) {
            field->setText("regtest test fixture");
            ++stage;
            active->findChild<QDialogButtonBox*>()->button(QDialogButtonBox::Ok)->click();
        }
        return;
    }
    if (stage == 11) {
        if (auto* range = qobject_cast<QInputDialog*>(active)) {
            range->setIntValue(2);
            ++stage;
            range->accept();
        }
        return;
    }
    if (auto* box = qobject_cast<QMessageBox*>(active)) {
        if (stage != 5 && stage != 7) return;
        const bool cancel = stage == 5;
        if (cancel) box->grab().save(Path("confirmation.png"));
        ++stage;
        box->button(cancel ? QMessageBox::Cancel : QMessageBox::Yes)->click();
        if (cancel) Save("cancelled", "ok");
        return;
    }
    if (active->objectName() != "regtestPQDialog") return;
    auto* send = active->findChild<QPushButton*>("pqSign");
    auto* preview = active->findChild<QPushButton*>("pqPreview");
    auto* status = active->findChild<QLabel*>("pqStatus");
    Save("status", QString::number(stage) + " " + status->text());
    if (stage == 1) {
        if (QFile::exists(Path("restore"))) {
            stage = 11;
            active->findChild<QPushButton*>("pqRecover")->click();
            return;
        }
        active->findChild<QComboBox*>("pqSuite")->setCurrentIndex(1);
        ++stage;
        active->findChild<QPushButton*>("pqCreate")->click();
    } else if (stage == 3) {
        auto* addresses = active->findChild<QComboBox*>("pqAddress");
        if (addresses->count() != 3 || addresses->findData(qEnvironmentVariable("LTC_PQ_GUI_SOURCE")) < 0) return;
        const auto address = addresses->currentData().toString();
        if (address.isEmpty()) return;
        Save("address", address);
        auto* from = active->findChild<QComboBox*>("pqFrom");
        from->setCurrentIndex(from->findData(qEnvironmentVariable("LTC_PQ_GUI_SOURCE")));
        auto* to = active->findChild<QComboBox*>("pqTo");
        to->setCurrentIndex(to->findData(address));
        preview->click();
        if (!send->isEnabled()) return;
        auto* fee = active->findChild<QSpinBox*>();
        fee->stepUp();
        if (send->isEnabled()) qFatal("Fee edit retained approval");
        fee->stepDown();
        preview->click();
        ++stage;
    } else if (stage == 4 && send->isEnabled()) {
        active->grab().save(Path("review.png"));
        ++stage;
        send->click();
    } else if (stage == 6 && QFile::exists(Path("approve"))) {
        ++stage;
        send->click();
    } else if (stage == 13 && status->text().startsWith("Checked the first 2")) {
        auto* from = active->findChild<QComboBox*>("pqFrom");
        auto* addresses = active->findChild<QComboBox*>("pqAddress");
        addresses->setCurrentIndex(addresses->findData(from->currentData()));
        auto* to = active->findChild<QComboBox*>("pqTo");
        to->setCurrentIndex(to->findData(qEnvironmentVariable("LTC_PQ_GUI_SOURCE")));
        active->findChild<QComboBox*>("pqSuite")->setCurrentIndex(1);
        active->grab().save(Path("restored.png"));
        Save("recovered", from->currentData().toString());
        stage = 10;
        active->close();
    } else if (stage == 9 && status->text().startsWith("Broadcast transaction")) {
        active->grab().save(Path("sent.png"));
        Save("done", status->text());
        ++stage;
        active->close();
    }
}

void Install()
{
    const auto directory = qEnvironmentVariable("LTC_PQ_GUI_TEST");
    if (directory.isEmpty() || qEnvironmentVariable("QT_QPA_PLATFORM") != "offscreen" ||
        !QDir(directory).exists() || qEnvironmentVariable("LTC_PQ_GUI_SOURCE").isEmpty()) {
        qFatal("Missing Qt test fixture");
    }
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, directory);
    QTimer::singleShot(250, Step);
}
} // namespace

Q_COREAPP_STARTUP_FUNCTION(Install)
