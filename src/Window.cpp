#include "Widgets.h"
#include <QScrollArea>
#include <QScreen>
#include <QPainter>
#include <QTreeWidget>
#include "Gui.h"
#include <QMimeData>
#include <QDragEnterEvent>
#include <QDropEvent>
#include <QUrl>

#include <QApplication>
#include <QComboBox>
#include <QClipboard>
#include <QFileInfo>
#include <QFileDialog>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QListView>
#include <QLocale>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QStackedWidget>
#include <QStyledItemDelegate>
#include <QTableWidget>
#include <QTimer>
#include <QVBoxLayout>

namespace Widgets {
QString q(const std::string& value) { return QString::fromStdString(value); }

QLabel* label(const QString& text, const char* style) {
    auto* l = new QLabel(text);
    l->setTextFormat(Qt::PlainText);
    l->setObjectName(style);
    l->setWordWrap(true);
    return l;
}

QPushButton* button(const QString& text, const char* style) {
    auto* b = new QPushButton(text);
    b->setObjectName(style);
    b->setAutoDefault(false);
    return b;
}

QVBoxLayout* card(QVBoxLayout* parent) {
    auto* box = new QFrame;
    box->setObjectName("card");
    parent->addWidget(box);
    auto* layout = new QVBoxLayout(box);
    layout->setContentsMargins(20,15,20,15);
    layout->setSpacing(10);
    return layout;
}
}

using namespace Widgets;

namespace {
class ChoiceList final : public QComboBox {
public:
    explicit ChoiceList(const QString& name) {
        setObjectName(name);
        auto* list = new QListView;
        list->setItemDelegate(new QStyledItemDelegate(list));
        list->setMouseTracking(true);
        setView(list);
    }

protected:
    void paintEvent(QPaintEvent* event) override {
        QComboBox::paintEvent(event);
        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing);
        painter.translate(width() - 18, height() / 2);
        painter.setPen(QPen(QColor(isEnabled() ? "#315369" : "#899bad"), 2,
                            Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
        painter.drawPolyline(QPolygonF{{-5,-2}, {0,3}, {5,-2}});
    }
};

QString sizeLabel(std::uintmax_t bytes) {
    const QLocale ru(QLocale::Russian);
    const auto exact = ru.toString(qulonglong(bytes)) + " байт";
    if (bytes < 1024 * 1024) return exact;
    return ru.toString(bytes / 1048576.0, 'f', 1) + " МиБ (" + exact + ")";
}

const QString defaultInspection = "Определение формата, SHA-256 и проверка YARA. Для программ ELF также показаны архитектура и библиотеки.";
const QString defaultTrace = "Выберите текстовый журнал strace до 2 МиБ с PID и временем записи. Параметры записи — -f -tt -yy -o.";
}

static QIcon navigationIcon(int index) {
    QPixmap pm(40,40);
    pm.fill(Qt::transparent);
    pm.setDevicePixelRatio(2);
    QPainter p(&pm);
    p.setRenderHint(QPainter::Antialiasing);
    p.setPen(QPen(QColor("#9dd7d1"),1.55,Qt::SolidLine,Qt::RoundCap,Qt::RoundJoin));
    auto line = [&](int x, int y, int a, int b) { p.drawLine(x,y,a,b); };
    auto box = [&](int x, int y, int w, int h) { p.drawRoundedRect(x,y,w,h,1.3,1.3); };
    switch (index) {
    case 0: p.drawEllipse(2,2,12,12); line(13,13,18,18); line(5,8,11,8); line(8,5,8,11); break;
    case 1: line(1,11,5,11); line(5,11,8,3); line(8,3,12,17); line(12,17,15,9); line(15,9,19,9); break;
    case 2: box(2,3,16,14); line(5,7,9,10); line(9,10,5,13); line(11,13,15,13); break;
    case 3: box(4,2,12,16); line(7,6,13,6); line(7,10,13,10); line(7,14,10,14); break;
    case 4: for (int x : {2,11}) for (int y : {2,11}) box(x,y,7,7); break;
    case 5: box(7,1,6,5); box(1,13,6,5); box(13,13,6,5); line(10,6,10,9); line(4,9,16,9); line(4,9,4,13); line(16,9,16,13); break;
    case 6: box(2,6,16,11); line(2,8,2,3); line(2,3,7,3); line(7,3,10,6); break;
    case 7: p.drawEllipse(2,2,16,16); line(10,5,10,10); line(10,10,14,12); break;
    case 8: for (int y : {5,10,15}) { int x = y==10 ? 13 : 7; line(2,y,x-2,y); line(x+2,y,18,y); p.drawEllipse(QPoint(x,y),2,2); } break;
    }
    p.end();
    return QIcon(pm);
}

Window::Window(const Profile& user)
    : sandbox_(std::filesystem::canonical("/proc/self/exe").parent_path(), user) {
    setWindowTitle("LinuxSandbox · Анализ файлов и сокетов");
    resize(QSize(1160, 744).boundedTo(screen()->availableGeometry().size() - QSize(16,48)));
    setAcceptDrops(true);
    auto* root = new QHBoxLayout(this);
    root->setContentsMargins(0,0,0,0);
    root->setSpacing(0);
    auto* left = new QFrame;
    left->setFixedWidth(246);
    left->setObjectName("side");
    auto* menu = new QVBoxLayout(left);
    menu->setContentsMargins(15,21,15,15);
    menu->setSpacing(4);
    auto* logo = new QHBoxLayout;
    logo->addWidget(brand());
    logo->addWidget(label("LinuxSandbox", "brand"), 1);
    menu->addLayout(logo);
    menu->addWidget(label("   Версия " SANDBOX_VERSION "   /   Linux x86-64", "sideNote"));
    const QStringList names{"Анализ файла", "Сетевые события", "Журнал сеанса", "Статический анализ",
                            "Сводка и отчёт", "Дерево процессов", "Файловые операции", "История", "Настройки"};
    for (int i : {Input, Overview, Static, Processes, Files, Network, Archive, Log, Settings}) {
        if (i == Input || i == Archive) {
            menu->addSpacing(13);
            menu->addWidget(label(i == Input ? "   Исследование" : "   Рабочая область", "section"));
        }
        nav_[i] = button(names[i], "nav");
        nav_[i]->setIcon(navigationIcon(i));
        nav_[i]->setIconSize(QSize(20,20));
        nav_[i]->setCheckable(true);
        menu->addWidget(nav_[i]);
        connect(nav_[i], &QPushButton::clicked, this, [this,i] { showPage(i); });
    }
    menu->addStretch();
    auto* uname = label(fontMetrics().elidedText(user.name, Qt::ElideRight,195), "sideNote");
    uname->setToolTip(user.name);
    menu->addWidget(uname);
    auto* logout = button("Выйти из профиля", "nav");
    connect(logout, &QPushButton::clicked, this, &QDialog::accept);
    menu->addWidget(logout);
    root->addWidget(left);
    auto* content = new QVBoxLayout;
    content->setContentsMargins(26,22,26,18);
    content->setSpacing(9);
    root->addLayout(content, 1);
    pages_ = new QStackedWidget;
    content->addWidget(pages_);
    for (int i = 0; i < PageCount; ++i) {
        auto* panel = new QWidget;
        auto* page = new QVBoxLayout(panel);
        page->setContentsMargins(0,0,0,0);
        page->setSpacing(12);
        page->addWidget(label(names[i], "heading"));
        if (i == Input) analysisPage(page);
        if (i == Network) eventsPage(page);
        if (i == Static) inspectionPage(page);
        if (i == Log) {
            page->addWidget(label("Журнал очищается при выходе. После запуска примера его можно сохранить с отчётом TXT."));
            journal_ = new QPlainTextEdit;
            journal_->setObjectName("journal");
            journal_->setReadOnly(true);
            page->addWidget(journal_);
        }
        if (i == Overview) overviewPage(page);
        if (i == Processes) processPage(page);
        if (i == Files) filePage(page);
        if (i == Archive) archivePage(page);
        if (i == Settings) settingsPage(page);
        auto* area = new QScrollArea;
        area->setFrameShape(QFrame::NoFrame);
        area->setWidgetResizable(true);
        area->setWidget(panel);
        pages_->addWidget(area);
    }
    notice_ = label("");
    notice_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    content->addWidget(notice_);
    auto* bottom = new QHBoxLayout;
    txt_ = button("Сохранить TXT");
    json_ = button("События в JSON");
    bottom->addStretch();
    bottom->addWidget(txt_);
    bottom->addWidget(json_);
    content->addLayout(bottom);
    connect(txt_, &QPushButton::clicked, this, [this] { save(ReportFormat::Text); });
    connect(json_, &QPushButton::clicked, this, [this] { save(ReportFormat::Json); });
    timer_ = new QTimer(this);
    connect(timer_, &QTimer::timeout, this, [this] {
        if (task_.wait_for(std::chrono::milliseconds(0)) != std::future_status::ready) return;
        timer_->stop();
        setEnabled(true);
        try {
            task_.get();
            refresh();
            showPage(inspectOnly_ ? Static : Overview);
            notice_->setText(sandbox_.historyWarning());
        } catch (const std::exception& e) {
            refresh();
            notice_->setText(QString::fromUtf8(e.what()));
        }
    });
    refresh();
    showPage(Input);
}

void Window::showPage(int index) {
    pages_->setCurrentIndex(index);
    notice_->clear();
    if (index == Static) showInspection();
    if (index == Archive || index == Settings) refreshHistory();
    updateExport();
    for (int i = 0; i < PageCount; ++i) nav_[i]->setChecked(i == index);
    if (index == Log) {
        journal_->clear();
        for (const auto& entry : sandbox_.journal()) journal_->appendPlainText(q(entry));
    }
}

void Window::analysisPage(QVBoxLayout* page) {
    page->addWidget(label("Перетащите файл в окно или выберите его на диске. Для проверки не нужны права на запуск."));
    auto* choice = card(page);
    choice->addWidget(label("Выбор файла", "subhead"));
    auto* tools = new QHBoxLayout;
    examples_ = new ChoiceList("examples");
    examples_->setPlaceholderText("Выбрать учебный пример…");
    examples_->setMinimumContentsLength(18);
    examples_->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    for (const auto& sample : sandbox_.samples())
        examples_->addItem(q(sample.title), q(sample.path.string()));
    examples_->setCurrentIndex(-1);
    tools->addWidget(examples_, 1);
    connect(examples_, &QComboBox::activated, this, [this](int index) {
        selectFile(examples_->itemData(index).toString());
    });
    auto* choose = button("Выбрать файл…");
    tools->addWidget(choose);
    choice->addLayout(tools);
    connect(choose, &QPushButton::clicked, this, [this] {
        const auto path = QFileDialog::getOpenFileName(this, "Выбор файла");
        if (!path.isEmpty()) selectFile(path);
    });
    file_ = label("Файл не выбран", "subhead");
    file_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    info_ = label("Выберите пример или откройте файл с диска.");
    info_->setObjectName("selectedInfo");
    choice->addWidget(file_);
    choice->addWidget(info_);

    auto* inspection = card(page);
    inspection->addWidget(label("Статический анализ   ·   до 64 МиБ", "subhead"));
    inspectionHint_ = label(defaultInspection);
    inspectionHint_->setObjectName("inspectionHint");
    inspection->addWidget(inspectionHint_);
    inspect_ = button("Проверить без запуска", "main");
    antivirus_ = button("Проверить с ClamAV");
    antivirus_->setToolTip("Статический анализ и проверка локальным антивирусом. Файл не отправляется в интернет.");
    antivirus_->setEnabled(false);
    inspect_->setEnabled(false);
    auto* checks = new QHBoxLayout;
    checks->addWidget(inspect_);
    checks->addWidget(antivirus_);
    checks->addStretch();
    inspection->addLayout(checks);
    connect(inspect_, &QPushButton::clicked, this, [this] { start(Task::StaticCheck); });
    connect(antivirus_, &QPushButton::clicked, this, [this] { start(Task::Antivirus); });

    auto* job = card(page);
    job->addWidget(label("Изолированный запуск   ·   до 5 с", "subhead"));
    launchHint_ = "Для запуска выберите учебный пример из списка.";
    status_ = label(launchHint_);
    job->addWidget(status_);
    auto* row = new QHBoxLayout;
    run_ = button("Запустить анализ");
    run_->setObjectName("dynamic");
    run_->setEnabled(false);
    details_ = button("Открыть события");
    row->addWidget(run_);
    row->addWidget(details_);
    row->addStretch();
    job->addLayout(row);
    connect(run_, &QPushButton::clicked, this, [this] { start(Task::Run); });
    connect(details_, &QPushButton::clicked, this, [this] { showPage(Network); });
    auto* traceCard = card(page);
    auto* logRow = new QHBoxLayout;
    auto* description = new QVBoxLayout;
    description->addWidget(label("Импорт журнала strace", "subhead"));
    traceHint_ = label(defaultTrace);
    traceHint_->setObjectName("traceHint");
    description->addWidget(traceHint_);
    logRow->addLayout(description, 1);
    trace_ = button("Разобрать журнал strace");
    trace_->setObjectName("importTrace");
    trace_->setEnabled(false);
    logRow->addWidget(trace_);
    traceCard->addLayout(logRow);
    connect(trace_, &QPushButton::clicked, this, [this] { start(Task::Trace); });
    page->addStretch();
}

void Window::eventsPage(QVBoxLayout* page) {
    count_ = label("");
    page->addWidget(count_);
    auto* tools = new QHBoxLayout;
    search_ = new QLineEdit;
    search_->setObjectName("eventSearch");
    search_->setClearButtonEnabled(true);
    search_->setPlaceholderText("Поиск по вызову, адресу, порту или коду ошибки");
    outcome_ = new ChoiceList("eventOutcome");
    outcome_->addItems({"Все события", "Успешные", "Ошибки", "Ожидание"});
    tools->addWidget(search_, 1);
    tools->addWidget(outcome_);
    page->addLayout(tools);
    table_ = new QTableWidget(0, 7);
    table_->setObjectName("events");
    table_->setHorizontalHeaderLabels({"PID", "Вызов", "Протокол", "IP", "Порт", "Статус", "Результат"});
    table_->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setStretchLastSection(true);
    table_->verticalHeader()->hide();
    table_->verticalHeader()->setDefaultSectionSize(30);
    table_->horizontalHeader()->setMinimumSectionSize(55);
    table_->horizontalHeader()->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setShowGrid(false);
    table_->setAlternatingRowColors(true);
    page->addWidget(table_, 1);
    page->addWidget(label("TXT содержит весь отчёт и журнал. В JSON попадут только видимые события."));
    connect(search_, &QLineEdit::textChanged, this, &Window::filter);
    connect(outcome_, &QComboBox::currentIndexChanged, this, &Window::filter);
}

void Window::selectFile(const QString& path) {
    notice_->clear();
    inspect_->setEnabled(false);
    antivirus_->setEnabled(false);
    trace_->setEnabled(false);
    run_->setEnabled(false);
    examples_->setCurrentIndex(-1);
    file_->setText("Файл не выбран");
    file_->setToolTip({});
    info_->clear();
    traceHint_->setText(defaultTrace);
    inspectionHint_->setText(defaultInspection);
    launchHint_ = "Для запуска выберите учебный пример из списка.";
    status_->setText(launchHint_);
    try {
        sandbox_.select(path.toStdString());
        reference_->clear();
        refresh();
        const auto f = sandbox_.fileInfo();
        const auto filename = q(f.path.filename().string());
        const bool runFile = filename.endsWith(".run", Qt::CaseInsensitive);
        inspect_->setEnabled(f.canInspect());
        antivirus_->setEnabled(f.canInspect());
        trace_->setEnabled(f.canImportTrace());
        if (!f.canInspect()) {
            inspectionHint_->setText("Файл превышает лимит статической проверки в 64 МиБ. Выберите файл меньшего размера.");
        } else if (runFile) {
            inspectionHint_->setText("Выберите «Проверить без запуска» для SHA-256 и YARA. Вторая кнопка дополнительно проверит файл .run по локальной базе ClamAV.");
        }
        if (f.canImportTrace())
            traceHint_->setText("В начале файла найдены PID и время. Нажмите «Разобрать журнал strace», чтобы увидеть события.");
        else if (f.traceHeader)
            traceHint_->setText("Журнал превышает 2 МиБ. Для импорта выберите журнал меньшего размера.");
        else
            traceHint_->setText("Для импорта выберите журнал strace до 2 МиБ с PID и временем записи.");
        examples_->setCurrentIndex(examples_->findData(q(f.path.string())));
        file_->setText(QFontMetrics(file_->font()).elidedText(q(f.path.string()), Qt::ElideMiddle,
                                                              qMax(240, file_->width()-10)));
        file_->setToolTip(q(f.path.string()));
        info_->setText(QString("%1    •    %2    •    %3")
                       .arg(f.traceHeader ? "Журнал strace" : q(f.type), sizeLabel(f.size),
                            f.canInspect() ? "Доступен для проверки" : "Больше 64 МиБ"));
        try {
            sandbox_.checkSelection();
            run_->setEnabled(true);
            launchHint_ = "Учебный пример проверен и готов к запуску.";
        } catch (const std::exception& e) {
            if (examples_->currentIndex() >= 0) launchHint_ = QString::fromUtf8(e.what());
        }
        status_->setText(launchHint_);
    } catch (const std::exception& e) { notice_->setText(QString::fromUtf8(e.what())); }
}

void Window::start(Task action) {
    inspectOnly_ = action == Task::StaticCheck || action == Task::Antivirus;
    notice_->clear();
    notice_->setText(action == Task::Antivirus ? "Проверка YARA и ClamAV без запуска файла. До 90 секунд…" :
                     inspectOnly_ ? "Чтение файла и проверка правил…" : "Выполняется анализ…");
    // До завершения задачи только рабочий поток обращается к ядру.
    setEnabled(false);
    try {
        task_ = std::async(std::launch::async, [this, action] {
            if (action == Task::Run) sandbox_.analyze();
            else if (action == Task::Trace) sandbox_.importTrace();
            else sandbox_.inspect(action == Task::Antivirus, databaseDir_);
        });
        timer_->start(40);
    } catch (const std::exception& e) {
        setEnabled(true);
        status_->setText(QString::fromUtf8(e.what()));
    }
}

void Window::refresh() {
    refreshActivity();
    const auto& result = sandbox_.lastAnalysis();
    details_->setEnabled(result && !result->events.empty());
    table_->setRowCount(0);
    search_->clear();
    outcome_->setCurrentIndex(0);
    status_->setText(result && result->traceHash.isEmpty() ? q(result->status) : launchHint_);
    if (result && !result->diagnostics.empty())
        status_->setText(status_->text() + " Подробности в журнале сеанса.");
    if (result) for (const auto& e : result->events) {
        QStringList fields{e.pid ? QString::number(e.pid) : "", q(e.call), q(e.protocol),
                           q(e.address), q(e.port), e.outcome(), q(e.result).section(" (",0,0)};
        const auto r = table_->rowCount();
        table_->insertRow(r);
        for (int col = 0; col < fields.size(); ++col) {
            auto* item = new QTableWidgetItem(fields[col].isEmpty() ? "—" : fields[col]);
            item->setToolTip(item->text().toHtmlEscaped());
            if (col == 5) item->setForeground(QColor(e.pending() ? "#94550a" : e.failed() ? "#b13923" : "#00766d"));
            table_->setItem(r,col,item);
        }
    }
    filter();
}

void Window::filter() {
    int visible = 0;
    for (int r = 0; r < table_->rowCount(); ++r) {
        const auto mode = outcome_->currentIndex();
        bool found = false;
        for (int c = 0; c < table_->columnCount(); ++c)
            found |= table_->item(r,c)->text().contains(search_->text().trimmed(), Qt::CaseInsensitive);
        if (search_->text().startsWith("pid:")) found = table_->item(r,0)->text()==search_->text().mid(4);
        const auto& event = sandbox_.lastAnalysis()->events.at(r);
        const bool show = found && (mode == 0 || (mode == 1 && !event.failed() && !event.pending()) ||
                                    (mode == 2 && event.failed()) || (mode == 3 && event.pending()));
        table_->setRowHidden(r, !show);
        visible += show;
    }
    updateExport();

    const auto name = count_->fontMetrics().elidedText(q(sandbox_.selected().filename().string()),Qt::ElideMiddle,320);
    count_->setText(table_->rowCount() ? QString("%1    •    Показано %2 из %3").arg(name).arg(visible).arg(table_->rowCount())
        : "Сетевых событий нет. Можно открыть журнал strace или запустить пример TCP или UDP.");
}

void Window::save(ReportFormat format) {
    try {
        const int page = pages_->currentIndex();
        std::filesystem::path path;
        if (page == Settings || page == Input) return;
        if (page == Static) path = sandbox_.saveInspection(format);
        else if (page == Archive) path = sandbox_.exportReport(archived(),format);
        else if (page == Network && format == ReportFormat::Json)
            path = sandbox_.saveEventsJson([this](int row) { return !table_->isRowHidden(row); });
        else if ((page == Network || page == Log) && format == ReportFormat::Text && sandbox_.lastAnalysis())
            path = sandbox_.saveReport();
        else path = sandbox_.exportReport(sandbox_.report(),format);
        notice_->setText("Сохранено в " + q(std::filesystem::absolute(path).string()));
        if (page == Log) journal_->appendPlainText(q(sandbox_.journal().back()));
    } catch (const std::exception& e) { notice_->setText(QString::fromUtf8(e.what())); }
}

void Window::updateExport() {
    const int page = pages_->currentIndex();
    const bool show = page != Settings && page != Input &&
        ((page != Log && page != Network && page != Processes && page != Files) || sandbox_.lastAnalysis());
    const bool available = page == Archive ? !archived().isEmpty() :
        page == Static ? bool(sandbox_.inspection()) : !sandbox_.report().isEmpty();
    txt_->setVisible(show);
    json_->setVisible(show && page != Log);
    txt_->setEnabled(available);
    json_->setText(page == Network ? "События в JSON" : "Сохранить JSON");
    bool hasVisible = false;
    for (int row = 0; row < table_->rowCount(); ++row)
        if (!table_->isRowHidden(row)) { hasVisible = true; break; }
    json_->setEnabled(page == Network ? hasVisible : available);
}

void Window::inspectionPage(QVBoxLayout* page) {
    auto* identity = card(page);
    auto* line = new QHBoxLayout;
    sample_ = label("", "subhead");
    line->addWidget(sample_, 1);
    copy_ = button("Копировать SHA-256");
    line->addWidget(copy_);
    identity->addLayout(line);
    digest_ = label("");
    digest_->setObjectName("digest");
    digest_->setStyleSheet("font: bold 14px 'DejaVu Sans Mono'; color:#006d65;");
    digest_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    identity->addWidget(digest_);
    auto* comparison = new QHBoxLayout;
    reference_ = new QLineEdit;
    reference_->setObjectName("reference");
    reference_->setPlaceholderText("Вставьте эталонный SHA-256 для сравнения");
    reference_->setClearButtonEnabled(true);
    auto* verdict = label("", "comparison");
    comparison->addWidget(reference_, 1);
    comparison->addWidget(verdict);
    identity->addLayout(comparison);
    clam_ = label("", "clamav");
    clam_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    identity->addWidget(clam_);
    connect(reference_, &QLineEdit::textChanged, this, [this, verdict](const QString& text) {
        static const QRegularExpression hex("^[0-9a-fA-F]{64}$");
        const auto value = text.trimmed();
        const bool valid = hex.match(value).hasMatch();
        const bool equal = valid && value.compare(digest_->text(), Qt::CaseInsensitive) == 0;
        verdict->setStyleSheet(equal ? "color:#006d65" : "color:#a0391d");
        verdict->setText(value.isEmpty() ? "" : !valid ? "Нужно 64 знака 0–9, A–F" :
                         equal ? "Хеши совпадают" : "Хеши различаются");
    });
    connect(copy_, &QPushButton::clicked, this, [this] {
        if (sandbox_.inspection()) {
            QApplication::clipboard()->setText(sandbox_.inspection()->sha256);
            notice_->setText("SHA-256 скопирован.");
        }
    });
    auto* metadata = card(page);
    formatHeading_ = label("Формат файла", "subhead");
    metadata->addWidget(formatHeading_);
    elfSummary_ = label("");
    elfSummary_->setObjectName("formatDetails");
    elfSummary_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    metadata->addWidget(elfSummary_);
    dependencies_ = new QPlainTextEdit;
    dependencies_->setStyleSheet("padding:3px; border:none; font:13px 'DejaVu Sans Mono'; color:#24485d;");
    dependencies_->setReadOnly(true);
    dependencies_->setFixedHeight(45);
    metadata->addWidget(dependencies_);
    matches_ = label("", "subhead");
    page->addWidget(matches_);
    rules_ = new QTableWidget(0, 2);
    rules_->setObjectName("rules");
    rules_->setHorizontalHeaderLabels({"Правило", "Что обнаружено"});
    rules_->verticalHeader()->hide();
    rules_->horizontalHeader()->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    rules_->horizontalHeader()->setStretchLastSection(true);
    rules_->setColumnWidth(0, 178);
    rules_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    rules_->setSelectionBehavior(QAbstractItemView::SelectRows);
    rules_->setAlternatingRowColors(true);
    rules_->setShowGrid(false);
    rules_->setMinimumHeight(98);
    page->addWidget(rules_, 1);
    page->addWidget(label("Совпадения описывают содержимое файла. По ним нельзя установить, безопасна ли программа."));
    page->addStretch(0);
}

void Window::showInspection() {
    const auto& result = sandbox_.inspection();
    rules_->setRowCount(0);
    rules_->setVisible(result && !result->hits.empty());
    copy_->setEnabled(result.has_value());
    if (!result || digest_->text() != result->sha256) reference_->clear();
    reference_->setVisible(result.has_value());
    clam_->setVisible(result && result->clam.status != "not_requested");
    dependencies_->setVisible(result && result->elf.has_value());
    formatHeading_->setText(result && result->format == "ELF" ? "Структура ELF" : "Формат файла");
    if (!result) {
        sample_->setText("Нет результата");
        digest_->setText("Откройте «Анализ файла» и нажмите «Проверить без запуска».");
        elfSummary_->setText("Формат, архитектура и библиотеки появятся после проверки.");
        matches_->setText("YARA · проверка не выполнялась");
        return;
    }
    const auto& r = *result;
    clam_->setText((r.clam.source == "folder" ? "ClamAV (папка баз)   ·   " : "ClamAV   ·   ") + r.clam.message);
    clam_->setStyleSheet(r.clam.status == "detected" ? "color:#a12722;font-weight:bold" :
                         r.clam.status == "no_match" ? "color:#24485d" : "color:#92400e");
    const auto size = "   ·   " + sizeLabel(r.size);
    const QFontMetrics metrics(sample_->font());
    const int space = qMax(100, sample_->width() - metrics.horizontalAdvance(size) - 6);
    sample_->setText(metrics.elidedText(r.filename, Qt::ElideMiddle, space) + size);
    sample_->setToolTip(r.filename.toHtmlEscaped());
    digest_->setText(r.sha256);
    if (r.elf) {
        const auto& e = *r.elf;
        elfSummary_->setText(QString("%1   ·   %2   ·   %3   ·   %4\nТочка входа %5    ·    Секций %6    ·    Сегментов %7")
                              .arg(e.format, e.machine, e.type, e.byteOrder, e.entry)
                              .arg(e.sections).arg(e.segments));
        dependencies_->setPlainText("DT_NEEDED   " + (e.libraries.isEmpty() ? QString("нет данных") :
                                                      e.libraries.join("   ")));
    } else if (r.format == "ELF") {
        elfSummary_->setText(r.elfStatus);
    } else if (r.filename.endsWith(".run", Qt::CaseInsensitive)) {
        elfSummary_->setText(r.format + "   ·   SHA-256 рассчитан по всему файлу .run без запуска.");
    } else elfSummary_->setText(r.format);
    matches_->setText(r.scanError.isEmpty()
        ? QString("YARA    ·    Совпадений %1 из %2").arg(r.hits.size()).arg(r.ruleCount)
        : r.scanError);
    for (const auto& hit : r.hits) {
        const int row = rules_->rowCount();
        rules_->insertRow(row);
        auto* id = new QTableWidgetItem(hit.name);
        id->setForeground(QColor("#00786f"));
        rules_->setItem(row, 0, id);
        auto* detail = new QTableWidgetItem(hit.description);
        detail->setToolTip(hit.description);
        rules_->setItem(row, 1, detail);
        rules_->setRowHeight(row, 50);
    }
}

static QString droppedFile(const QMimeData* data) {
    const auto urls = data->urls();
    if (urls.size() != 1 || !urls.front().isLocalFile() || !urls.front().host().isEmpty()) return {};
    return urls.front().toLocalFile();
}

void Window::dragEnterEvent(QDragEnterEvent* event) {
    if (isEnabled() && !task_.valid() && !droppedFile(event->mimeData()).isEmpty())
        event->acceptProposedAction();
}

void Window::dropEvent(QDropEvent* event) {
    const auto file = droppedFile(event->mimeData());
    if (!isEnabled() || task_.valid() || file.isEmpty()) return;
    showPage(Input);
    selectFile(file);
    event->acceptProposedAction();
}
