#include "Gui.h"
#include "Widgets.h"
#include <QHeaderView>
#include <QComboBox>
#include <QPlainTextEdit>
#include <QTableWidget>
#include <QTreeWidget>
#include <QLineEdit>
#include <QMap>
#include <algorithm>

using namespace Widgets;

void Window::overviewPage(QVBoxLayout* page) {
    auto* head = card(page);
    title_ = label("", "subhead");
    subtitle_ = label("");
    head->addWidget(title_);
    head->addWidget(subtitle_);
    auto* row = new QHBoxLayout;
    const Page target[] = {Processes, Files, Network, Static};
    const QStringList names{"Процессы","Операции с файлами","Сетевые события","Совпадения YARA"};
    for (int i=0; i<4; ++i) {
        metrics_[i] = button("", "metric");
        metrics_[i]->setFixedHeight(90);
        metrics_[i]->setAccessibleName(names[i]);
        metrics_[i]->setCursor(Qt::PointingHandCursor);
        metrics_[i]->setSizePolicy(QSizePolicy::Ignored,QSizePolicy::Fixed);
        auto* tile = new QVBoxLayout(metrics_[i]);
        tile->setContentsMargins(12,9,10,9);
        tile->setSpacing(1);
        values_[i] = label("", "value");
        auto* caption = label(names[i],"caption");
        for (auto* part : {values_[i],caption}) {
            part->setAttribute(Qt::WA_TransparentForMouseEvents);
            tile->addWidget(part);
        }
        row->addWidget(metrics_[i], 1);
        connect(metrics_[i], &QPushButton::clicked, this, [this, dest=target[i]] { showPage(dest); });
    }
    page->addLayout(row);
    insight_ = label("", "insight");
    page->addWidget(insight_);
    page->addWidget(label("Сводный отчёт", "subhead"));
    summaryText_ = new QPlainTextEdit;
    summaryText_->setObjectName("summary");
    summaryText_->setReadOnly(true);
    page->addWidget(summaryText_, 1);
}

void Window::processPage(QVBoxLayout* page) {
    processCount_ = label("");
    page->addWidget(processCount_);
    processes_ = new QTreeWidget;
    processes_->setObjectName("processes");
    processes_->setHeaderLabels({"Процесс", "PID", "Время", "Сеть", "Файлы", "Завершение"});
    processes_->setAlternatingRowColors(true);
    processes_->setIndentation(24);
    auto* header = processes_->header();
    header->setSectionResizeMode(QHeaderView::ResizeToContents);
    header->setSectionResizeMode(0, QHeaderView::Stretch);
    header->setStretchLastSection(false);
    header->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    page->addWidget(processes_,1);
    auto* related = button("Найти события процесса в сети");
    auto* disk = button("Показать операции с файлами");
    disk->setEnabled(false);
    related->setEnabled(false);
    connect(processes_, &QTreeWidget::itemSelectionChanged, this, [this,related,disk] {
        related->setEnabled(!processes_->selectedItems().isEmpty());
        disk->setEnabled(!processes_->selectedItems().isEmpty());
    });
    connect(related, &QPushButton::clicked, this, [this] {
        if (!processes_->currentItem()) return;
        outcome_->setCurrentIndex(0);
        search_->setText("pid:" + processes_->currentItem()->text(1));
        showPage(Network);
    });
    connect(disk, &QPushButton::clicked, this, [this] {
        if (!processes_->currentItem()) return;
        fileSearch_->setText("pid:" + processes_->currentItem()->text(1));
        showPage(Files);
    });
    auto* links = new QHBoxLayout;
    links->addWidget(related);
    links->addWidget(disk);
    links->addStretch();
    page->addLayout(links);
    page->addWidget(label("PID действует только внутри запуска. Ветви показывают дочерние процессы. Код 0 означает штатное завершение."));
}

void Window::filePage(QVBoxLayout* page) {
    fileCount_ = label("");
    page->addWidget(fileCount_);
    fileSearch_ = new QLineEdit;
    fileSearch_->setPlaceholderText("Поиск по операции, пути или PID");
    fileSearch_->setClearButtonEnabled(true);
    fileSearch_->setObjectName("fileSearch");
    page->addWidget(fileSearch_);
    files_ = new QTableWidget(0,5);
    files_->setObjectName("files");
    files_->setHorizontalHeaderLabels({"Время","PID","Операция","Путь","Результат"});
    files_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    files_->setSelectionBehavior(QAbstractItemView::SelectRows);
    files_->setAlternatingRowColors(true);
    files_->setShowGrid(false);
    files_->verticalHeader()->hide();
    files_->verticalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    auto* header = files_->horizontalHeader();
    header->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    header->setSectionResizeMode(QHeaderView::ResizeToContents);
    header->setSectionResizeMode(3,QHeaderView::Interactive);
    files_->setColumnWidth(3,260);
    header->setStretchLastSection(true);
    page->addWidget(files_,1);
    connect(fileSearch_,&QLineEdit::textChanged,this,[this](const QString& text) {
        for (int r=0; r<files_->rowCount(); ++r) {
            bool match = false;
            for (int c=0; c<files_->columnCount(); ++c)
                match |= files_->item(r,c)->text().contains(text.trimmed(),Qt::CaseInsensitive);
            if (text.startsWith("pid:")) match = files_->item(r,1)->text()==text.mid(4);
            files_->setRowHidden(r,!match);
        }
    });
    page->addWidget(label("Показаны распознанные операции с путями внутри /tmp. Время указано как в журнале strace."));
}

void Window::refreshActivity() {
    const auto& run = sandbox_.lastAnalysis();
    const auto& scan = sandbox_.inspection();
    const auto& report = sandbox_.report();
    const bool imported = report["mode"].toString() == "trace";
    const auto name = title_->fontMetrics().elidedText(report.value("file").toString(),Qt::ElideMiddle,360);
    title_->setText(report.isEmpty() ? "Пока нет результатов" :
        name + "     ·     " + report["status"].toString());
    subtitle_->setText(report.isEmpty() ? "Выберите файл или учебный пример в разделе «Анализ файла»." :
        QString("%1    ·    %2 мс    ·    %3").arg(imported ? "Разбор журнала" : run ? "Изолированный запуск" : "Статическая проверка")
            .arg(report["durationMs"].toInteger()).arg(imported ? "Без запуска программы" : scan ? scan->format : "Проверка допуска"));
    const QStringList values{run ? QString::number(run->processes.size()) : "—",
        run ? QString::number(run->files.size()) : "—", run ? QString::number(run->events.size()) : "—",
        scan && scan->scanError.isEmpty() ? QString("%1 из %2").arg(scan->hits.size()).arg(scan->ruleCount) : "—"};
    for (int i=0; i<4; ++i) {
        values_[i]->setText(values[i]);
        metrics_[i]->setEnabled(i==3 ? bool(scan) : bool(run));
    }
    QString detail = "Для просмотра подробностей нажмите на показатель.";
    if (imported) detail = run->diagnostics.empty()
        ? "Выберите показатель, чтобы увидеть события из журнала. Время соответствует исходной записи."
        : QString::fromStdString(run->diagnostics);
    else if (run && run->status != "Анализ завершён.") detail = "Подробности запуска доступны в журнале сеанса.";
    else if (run && run->events.empty()) detail = "Сетевых вызовов не зарегистрировано. Результаты доступны в дереве процессов и списке файловых операций.";
    else if (run && report["networkErrors"].toInt()>0)
        detail = QString("Ошибок сети: %1. В разделе «Сетевые события» выберите фильтр «Ошибки».").arg(report["networkErrors"].toInt());
    else if (run) detail = "Сетевые операции завершились без ошибок. Выберите показатель для просмотра событий.";
    else if (scan) detail = "Файл проверен без запуска. Совпадения YARA сами по себе не доказывают вредоносность.";
    insight_->setText(detail);
    summaryText_->setPlainText(report["text"].toString());
    processes_->clear();
    fileSearch_->clear();
    files_->setRowCount(0);
    const auto hint = "Откройте журнал strace или запустите учебный пример.";
    processCount_->setText(hint);
    fileCount_->setText(hint);
    if (!run) return;
    processCount_->setText(QString("%1    ·    Процессов в трассе: %2").arg(name).arg(run->processes.size()));
    QMap<int,QTreeWidgetItem*> nodes;
    for (const auto& p : run->processes) {
        const auto count = [&p](const auto& events) {
            return std::count_if(events.begin(), events.end(), [&p](const auto& e) { return e.pid==p.pid; });
        };
        nodes[p.pid] = new QTreeWidgetItem(QStringList{p.name,QString::number(p.pid),p.started,
            QString::number(count(run->events)),QString::number(count(run->files)),p.status});
    }
    for (const auto& p : run->processes) {
        auto* item = nodes.value(p.pid);
        if (auto* parent = nodes.value(p.parent)) parent->addChild(item);
        else processes_->addTopLevelItem(item);
    }
    processes_->expandAll();
    fileCount_->setText(QString("%1    ·    Операций в /tmp: %2").arg(name).arg(run->files.size()));
    for (const auto& f : run->files) {
        const int row = files_->rowCount();
        files_->insertRow(row);
        const auto path = f.destination.isEmpty() ? f.path : f.path + "\n→ " + f.destination;
        const QStringList columns{f.time,QString::number(f.pid),f.action,path,f.result};
        for (int c=0; c<columns.size(); ++c) {
            auto* item = new QTableWidgetItem(columns[c]);
            item->setToolTip(columns[c].toHtmlEscaped());
            if (c==4) item->setForeground(QColor(f.success ? "#00766d" : "#b13923"));
            files_->setItem(row,c,item);
        }
    }
}
