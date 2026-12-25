#include "Gui.h"
#include "History.h"
#include "Widgets.h"
#include <QCheckBox>
#include <QDateTime>
#include <QFileDialog>
#include <QHeaderView>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QTableWidget>

using namespace Widgets;

void Window::archivePage(QVBoxLayout* page) {
    archiveCount_ = label("");
    page->addWidget(archiveCount_);
    historySearch_ = new QLineEdit;
    historySearch_->setObjectName("historySearch");
    historySearch_->setPlaceholderText("Поиск по файлу, формату, SHA-256 или сигнатуре ClamAV");
    historySearch_->setClearButtonEnabled(true);
    page->addWidget(historySearch_);
    records_ = new QTableWidget(0,5);
    records_->setObjectName("records");
    records_->setHorizontalHeaderLabels({"Дата и время","Файл","Режим","YARA","Сеть"});
    records_->horizontalHeader()->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    records_->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    records_->horizontalHeader()->setSectionResizeMode(1,QHeaderView::Stretch);
    records_->verticalHeader()->hide();
    records_->verticalHeader()->setDefaultSectionSize(36);
    records_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    records_->setSelectionMode(QAbstractItemView::SingleSelection);
    records_->setSelectionBehavior(QAbstractItemView::SelectRows);
    records_->setShowGrid(false);
    records_->setAlternatingRowColors(true);
    page->addWidget(records_,1);
    page->addWidget(label("Сохранённый отчёт", "subhead"));
    preview_ = new QPlainTextEdit;
    preview_->setReadOnly(true);
    preview_->setObjectName("historyPreview");
    preview_->setPlaceholderText("Выберите запись в таблице.");
    page->addWidget(preview_,1);
    connect(historySearch_,&QLineEdit::textChanged,this,&Window::filterHistory);
    connect(records_,&QTableWidget::itemSelectionChanged,this,&Window::selectRecord);
}

void Window::settingsPage(QVBoxLayout* page) {
    auto* settings = card(page);
    settings->addWidget(label("Хранение результатов","subhead"));
    historyEnabled_ = new QCheckBox("Сохранять последние 50 отчётов в профиле");
    settings->addWidget(historyEnabled_);
    settings->addWidget(label("История содержит имена файлов, хеши и результаты проверок. Копии файлов не сохраняются. Очистка истории не удаляет экспортированные отчёты."));
    auto* clear = button("Очистить историю");
    settings->addWidget(clear,0,Qt::AlignLeft);
    connect(historyEnabled_, &QCheckBox::clicked,this,[this](bool on) {
        try {
            sandbox_.history().setEnabled(on);
            notice_->setText(on ? "Новые проверки будут сохраняться." : "Сохранение новых проверок отключено.");
        } catch (const std::exception& e) {
            historyEnabled_->setChecked(!on);
            notice_->setText(QString::fromUtf8(e.what()));
        }
    });
    connect(clear,&QPushButton::clicked,this,[this] {
        QMessageBox confirm(QMessageBox::Question,"История","Очистить историю текущего профиля?",QMessageBox::NoButton,this);
        auto* remove = confirm.addButton("Удалить",QMessageBox::DestructiveRole);
        confirm.setDefaultButton(confirm.addButton("Отмена",QMessageBox::RejectRole));
        confirm.exec();
        if (confirm.clickedButton()!=remove) return;
        try {
            sandbox_.history().clear();
            refreshHistory();
            notice_->setText("История очищена.");
        } catch (const std::exception& e) { notice_->setText(QString::fromUtf8(e.what())); }
    });
    auto* bases = card(page);
    bases->addWidget(label("Базы ClamAV", "subhead"));
    bases->addWidget(label("Для работы без сети выберите папку с main и daily (.cvd или .cld) из доверенной установки ClamAV. Выбор действует до выхода из профиля."));
    auto* source = label("Используются системные базы.");
    bases->addWidget(source);
    auto* row = new QHBoxLayout;
    auto* choose = button("Выбрать папку баз…");
    auto* reset = button("Использовать системные");
    reset->setEnabled(false);
    row->addWidget(choose);
    row->addWidget(reset);
    row->addStretch();
    bases->addLayout(row);
    connect(choose, &QPushButton::clicked, this, [this, source, reset] {
        const auto dir = QFileDialog::getExistingDirectory(this, "Папка баз ClamAV", databaseDir_);
        if (dir.isEmpty()) return;
        try {
            databaseFiles(dir);
            databaseDir_ = dir;
            source->setText(source->fontMetrics().elidedText(dir, Qt::ElideMiddle, qMax(240,source->width()-10)));
            reset->setEnabled(true);
            notice_->setText("Сканер проверит базы при анализе файла.");
        } catch (const std::exception& e) { notice_->setText(QString::fromUtf8(e.what())); }
    });
    connect(reset, &QPushButton::clicked, this, [this, source, reset] {
        databaseDir_.clear();
        source->setText("Используются системные базы.");
        reset->setEnabled(false);
        notice_->clear();
    });
    auto* limits = card(page);
    limits->addWidget(label("Ограничения анализа","subhead"));
    limits->addWidget(label("Статическая проверка    ·    до 64 МиБ    ·    4 локальных правила YARA"));
    limits->addWidget(label("Импорт strace    ·    текстовый журнал до 2 МиБ с PID и временем записи"));
    limits->addWidget(label(QString("Запуск    ·    примеров в сборке: %1    ·    до 5 с").arg(sandbox_.samples().size())));
    limits->addWidget(label("Сеть    ·    отдельное пространство имён    ·    127.0.0.1"));
    limits->addWidget(label("Файловые операции    ·    временный каталог /tmp внутри песочницы"));
    page->addStretch();
}

void Window::refreshHistory() {
    history_ = {};
    historyEnabled_->setEnabled(false);
    try {
        const auto data = sandbox_.history().load();
        history_ = data.records;
        historyEnabled_->setChecked(data.enabled);
        historyEnabled_->setEnabled(true);
    } catch (const std::exception& e) { notice_->setText(QString::fromUtf8(e.what())); }
    const QSignalBlocker block(records_);
    records_->setRowCount(0);
    for (const auto& entry : history_) {
        const auto obj = entry.toObject();
        const auto yara = obj["yara"].toObject();
        const auto date = QDateTime::fromString(obj["date"].toString(),Qt::ISODateWithMs);
        const auto full = obj["mode"].toString()=="dynamic";
        const auto imported = obj["mode"].toString()=="trace";
        const QStringList values{date.toString("dd.MM.yyyy  HH:mm:ss"), obj["file"].toString(),
            imported ? "Журнал" : full ? "Запуск" : "Статика",
            yara["completed"].toBool() ? QString::number(yara["matches"].toArray().size()) : "—",
            (full || imported) ? QString::number(obj["network"].toArray().size()) : "—"};
        const int row = records_->rowCount();
        records_->insertRow(row);
        for (int c=0; c<values.size(); ++c) {
            auto* item = new QTableWidgetItem(values[c]);
            item->setToolTip(values[c].toHtmlEscaped());
            records_->setItem(row,c,item);
        }
    }
    filterHistory();
}

void Window::filterHistory() {
    const auto text = historySearch_->text().trimmed();
    int first=-1, count=0;
    for (int row=0; row<history_.size(); ++row) {
        const auto entry = history_[row].toObject();
        const auto fields = entry["file"].toString()+" "+entry["format"].toString()+" "+entry["sha256"].toString()
            +" "+entry["clamav"].toObject()["signature"].toString()+" "+entry["traceSha256"].toString();
        const bool show = fields.contains(text,Qt::CaseInsensitive);
        records_->setRowHidden(row,!show);
        if (show) {
            if (first<0) first=row;
            ++count;
        }
    }
    archiveCount_->setText(QString("Показано %1 из %2    ·    %3").arg(count).arg(history_.size())
        .arg(historyEnabled_->isChecked() ? "Сохраняются последние 50 проверок" : "Сохранение отключено"));
    if (first>=0) records_->selectRow(first);
    else records_->clearSelection();
    selectRecord();
}

QJsonObject Window::archived() const {
    const auto selected = records_->selectionModel()->selectedRows();
    if (selected.isEmpty()) return {};
    return history_.at(selected.front().row()).toObject();
}

void Window::selectRecord() {
    preview_->setPlainText(archived()["text"].toString());
    updateExport();
}
