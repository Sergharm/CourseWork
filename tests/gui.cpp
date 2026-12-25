#include <QTreeWidget>
#include <QCheckBox>
#include "Gui.h"
#include <QApplication>
#include <QAbstractItemView>
#include <QCryptographicHash>
#include <QComboBox>
#include <QMimeData>
#include <QDragEnterEvent>
#include <QDropEvent>
#include <QUrl>
#include <QClipboard>
#include <QDir>
#include <QElapsedTimer>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTableWidget>
#include <QTemporaryDir>
#include <QThread>
#include <QUuid>
#include <iostream>
#include <sys/stat.h>

namespace {
void require(bool ok, const char* text) {
    if (!ok) throw std::runtime_error(text);
}

// Снимки интерфейса сохраняются только при явном выборе каталога.
void snapshot(QWidget& widget, const QString& file) {
    QApplication::processEvents();
    const auto folder = qEnvironmentVariable("SANDBOX_TEST_IMAGES");
    if (!folder.isEmpty())
        require(widget.grab().save(folder + "/" + file + ".png"), "Ошибка сохранения снимка");
}
void click(QWidget& parent, const QString& text) {
    for (auto* b : parent.findChildren<QPushButton*>()) {
        if (b->text() == text && b->isVisible() && b->isEnabled()) {
            b->click();
            QApplication::processEvents();
            return;
        }
    }
    throw std::runtime_error("Кнопка недоступна: " + text.toStdString());
}


void chooseExample(Window& window, const QString& filename) {
    auto* list = window.findChild<QComboBox*>("examples");
    const auto path = QCoreApplication::applicationDirPath() + "/" + filename;
    const int row = list ? list->findData(path) : -1;
    require(row >= 0, "В списке нет запрошенного примера");
    list->setCurrentIndex(row);
    list->activated(row);
    QApplication::processEvents();
    require(window.findChild<QPushButton*>("dynamic")->isEnabled(), "Запуск примера недоступен");
}

void run(Window& window, const QString& action = "Запустить анализ") {
    click(window, action);
    QElapsedTimer clock;
    clock.start();
    while (!window.isEnabled() && clock.elapsed() < 7500) {
        QApplication::processEvents();
        QThread::msleep(20);
    }
    require(window.isEnabled(), "Окно зависло");
}

void dropFile(Window& window, const QFile& file) {
    QMimeData mime;
    mime.setUrls({QUrl::fromLocalFile(QFileInfo(file).absoluteFilePath())});
    QDragEnterEvent enter(QPoint(2,2), Qt::CopyAction, &mime, Qt::LeftButton, Qt::NoModifier);
    QApplication::sendEvent(&window, &enter);
    QDropEvent drop(QPointF(2,2), Qt::CopyAction, &mime, Qt::LeftButton, Qt::NoModifier);
    QApplication::sendEvent(&window, &drop);
    require(drop.isAccepted(), "Перетаскивание файла");
}

void checkPopup(QComboBox* box, const QString& name) {
    box->showPopup();
    QApplication::processEvents();
    const auto palette = box->view()->palette();
    require(palette.color(QPalette::Base).lightness() > 200 &&
            palette.color(QPalette::Text).lightness() < 100 &&
            palette.color(QPalette::HighlightedText).lightness() > 200 &&
            palette.color(QPalette::Highlight).lightness() < 115, "Контраст раскрытого списка");
    snapshot(*box->view()->window(), name);
    box->hidePopup();
}

void checkInstaller(Window& window) {
    // Установщик без права запуска. Метка в самом конце, за пределами первых 2 МиБ.
    QFile file("Example-Setup.run");
    const QByteArray marker = "LINUXSANDBOX_DEMO_V1";
    require(file.open(QIODevice::ReadWrite) && file.write("#!/bin/bash\nexit 0\n") > 0 &&
            file.write(QByteArray(8192, '#')) == 8192 && file.seek(40197691 - marker.size()) &&
            file.write(marker) == marker.size() && file.seek(0), "Подготовка файла .run");
    QCryptographicHash hash(QCryptographicHash::Sha256);
    require(hash.addData(&file), "Эталонный хеш установщика");
    file.close();
    dropFile(window, file);
    require(!window.findChild<QPushButton*>("dynamic")->isEnabled() &&
            !window.findChild<QPushButton*>("importTrace")->isEnabled() &&
            window.findChild<QLabel*>("inspectionHint")->text().contains(".run"), "Режим для установщика");
    snapshot(window, "run-input");
    run(window, "Проверить без запуска");
    auto* hits = window.findChild<QTableWidget*>("rules");
    const auto details = window.findChild<QLabel*>("formatDetails")->text();
    require(window.findChild<QLabel*>("digest")->text() == QString::fromLatin1(hash.result().toHex()) &&
            details.contains("bash с двоичными данными") && details.contains("без запуска") &&
            hits->rowCount()==1 && hits->item(0,0)->text()=="Demo_Marker", "Проверка всего файла .run");
    snapshot(window,"run-result");
    click(window, "Анализ файла");
    require(file.resize(64 * 1024 * 1024 + 1), "Файл сверх лимита");
    dropFile(window, file);
    for (auto* b : window.findChildren<QPushButton*>())
        if (b->text().startsWith("Проверить")) require(!b->isEnabled(), "Статический лимит");
    require(window.findChild<QLabel*>("inspectionHint")->text().contains("64 МиБ"), "Подсказка о лимите");
}
}

int main(int argc, char** argv) {
    umask(0077);
    QTemporaryDir tmp;
    if (!tmp.isValid() || !QDir::setCurrent(tmp.path())) return 1;
    qputenv("XDG_DATA_HOME", tmp.path().toUtf8());
    QApplication app(argc, argv);
    if (!app.arguments().contains("--events")) {
        QPalette dark(QColor("#23262e"));
        dark.setColor(QPalette::Base, QColor("#23262e"));
        dark.setColor(QPalette::Text, Qt::white);
        dark.setColor(QPalette::Highlight, Qt::white);
        dark.setColor(QPalette::HighlightedText, Qt::black);
        app.setPalette(dark);
    }
    setupStyle();
    try {
        Account account;
        const auto password = QUuid::createUuid().toString().leftJustified(124, 'x') + "';%_";
        Login first(account);
        first.show();
        snapshot(first, "create");
        first.findChild<QLineEdit*>("name")->setText("Оператор");
        auto* pass = first.findChild<QLineEdit*>("password");
        auto* repeat = first.findChild<QLineEdit*>("repeat");
        require(pass->echoMode() == QLineEdit::Password, "Видимый пароль");
        first.findChild<QLineEdit*>("name")->setText("Оператор';");
        pass->setText(password);
        repeat->setText(password);
        click(first, "Создать профиль и войти");
        require(!account.hasProfiles(), "Недопустимые символы в имени");
        first.findChild<QLineEdit*>("name")->setText("Оператор");
        pass->setText(password);
        repeat->setText("другое значение");
        click(first, "Создать профиль и войти");
        require(!account.hasProfiles(), "Несовпадение паролей");
        pass->setText(password);
        repeat->setText(password);
        click(first, "Создать профиль и войти");
        require(first.result() == QDialog::Accepted, "Создание профиля");
        Login next(account);
        next.show();
        snapshot(next, "login");
        auto* name = next.findChild<QLineEdit*>("name");
        auto* error = next.findChild<QLabel*>("error");
        auto rejectLogin = [&](const QString& user, const QString& secret) {
            name->setText(user);
            next.findChild<QLineEdit*>("password")->setText(secret);
            click(next, "Войти");
            require(next.isVisible() && error->text() == "Неверное имя или пароль.",
                    "Ошибка входа должна быть общей для имени и пароля");
        };
        rejectLogin("Оператор';", password);
        rejectLogin("Оператор", "ошибка");
        rejectLogin("Оператор", password + "x");
        next.findChild<QLineEdit*>("password")->setText(password);
        click(next, "Войти");
        require(next.result() == QDialog::Accepted, "Вход");
        Window window(next.profile());
        window.resize(1160,744);
        window.show();
        chooseExample(window, "test_tcp");
        snapshot(window, "file");
        checkPopup(window.findChild<QComboBox*>("examples"), "examples-popup");
        run(window, "Проверить без запуска");
        auto* digest = window.findChild<QLabel*>("digest");
        auto* rules = window.findChild<QTableWidget*>("rules");
        require(digest->isVisible() && digest->text().size() == 64, "Отображение SHA-256");
        require(rules->rowCount() > 0 && rules->item(0,0)->text() == "ELF_Network", "Результат YARA");
        snapshot(window, "static");
        click(window, "Копировать SHA-256");
        require(QApplication::clipboard()->text() == digest->text(), "Копирование SHA-256");
        auto* reference = window.findChild<QLineEdit*>("reference");
        auto* comparison = window.findChild<QLabel*>("comparison");
        reference->setText(" " + digest->text().toUpper() + " ");
        require(comparison->text() == "Хеши совпадают", "Сверка с эталоном");
        snapshot(window, "compare");
        reference->setText(QString(64, '0'));
        require(comparison->text() == "Хеши различаются", "Различие хешей");
        reference->setText(digest->text() + "0");
        require(comparison->text().startsWith("Нужно"), "Нельзя обрезать длинный хеш");
        if (!app.arguments().contains("--events")) {
            click(window, "Сохранить TXT");
            click(window, "Сохранить JSON");
            QDir reports("reports/Оператор");
            require(reports.entryList({"*.json"}, QDir::Files).size() == 1 &&
                    reports.entryList({"*.txt"}, QDir::Files).size() == 1, "Статический экспорт");
            click(window, "Анализ файла");
            QFile demo("example.txt");
            require(demo.open(QIODevice::WriteOnly), "Создание примера");
            demo.write("LINUXSANDBOX_DEMO_V1\nhttps://example.invalid/demo\n");
            demo.close();
            dropFile(window, demo);
            require(!window.findChild<QPushButton*>("dynamic")->isEnabled(), "Доступен запуск чужого файла");
            run(window, "Проверить без запуска");
            require(rules->rowCount() == 2, "Отображение двух совпадений");
            require(reference->text().isEmpty(), "Сброс эталона при смене файла");
            reference->setText("9af0ea727817b5a3a1bbfa3fc217d4092f3ced47862ae872e978daf8c649a5bc");
            require(comparison->text() == "Хеши совпадают", "Хеш контрольного примера");
            snapshot(window, "marker");
            if (!QFileInfo("/usr/bin/clamscan").isExecutable()) {
                click(window, "Анализ файла");
                run(window, "Проверить с ClamAV");
                auto* clam = window.findChild<QLabel*>("clamav");
                require(clam && clam->isVisible() && clam->text().contains("Установите") &&
                        rules->rowCount()==2, "Отдельный результат при отсутствии ClamAV");
                snapshot(window, "missing-av");
            }
            click(window, "Анализ файла");
            checkInstaller(window);
            QFile trace("curl.trace");
            const auto recording = qEnvironmentVariable("SANDBOX_TEST_TRACE");
            if (recording.isEmpty()) {
                require(trace.open(QIODevice::WriteOnly), "Создание журнала");
                trace.write("45 14:01:02.000001 execve(\"/usr/bin/curl\", [], []) = 0\n"
                            "45 14:01:02.000002 socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) = 4\n"
                            "45 14:01:02.000003 connect(4, {sin_port=htons(1), sin_addr=inet_addr(\"127.0.0.1\")}, 16) = -1 ECONNREFUSED\n");
                trace.close();
            } else require(QFile::copy(recording, trace.fileName()), "Копирование журнала");
            dropFile(window, trace);
            require(window.findChild<QPushButton*>("importTrace")->isEnabled(), "Импорт журнала доступен");
            run(window, "Разобрать журнал strace");
            const auto text = window.findChild<QPlainTextEdit*>("summary")->toPlainText();
            require(text.contains("127.0.0.1") && text.contains("ECONNREFUSED") &&
                    text.contains("SHA-256 журнала"), "Разбор трассы curl");
            snapshot(window,"trace-overview");
            click(window,"Дерево процессов");
            snapshot(window,"trace-tree");
            click(window,"Сетевые события");
            snapshot(window,"trace-network");
            checkPopup(window.findChild<QComboBox*>("eventOutcome"), "filter-popup");
        }
        click(window, "Анализ файла");
        if (app.arguments().contains("--events")) {
            run(window);
            snapshot(window,"overview");
            require(window.findChild<QPlainTextEdit*>("summary")->toPlainText().contains("tcp-done.txt"),"Сводка файлов");
            click(window,"Дерево процессов");
            auto* tree = window.findChild<QTreeWidget*>("processes");
            require(tree->topLevelItemCount()==1 && tree->topLevelItem(0)->childCount()==1,"Дерево TCP");
            auto* child = tree->topLevelItem(0)->child(0);
            tree->setCurrentItem(child);
            snapshot(window,"processes");
            window.resize(980,670);
            snapshot(window,"compact");
            window.resize(1160,744);
            click(window,"Показать операции с файлами");
            auto* fileRows = window.findChild<QTableWidget*>("files");
            require(!fileRows->isRowHidden(0) && fileRows->isRowHidden(3),"Отбор файлов процесса");
            window.findChild<QLineEdit*>("fileSearch")->clear();
            click(window,"Дерево процессов");
            click(window,"Найти события процесса в сети");
            require(window.findChild<QLineEdit*>("eventSearch")->text()=="pid:"+child->text(1),"Переход к событиям");
            click(window,"Файловые операции");
            auto* files = window.findChild<QTableWidget*>("files");
            require(files->rowCount()==6 && files->item(4,3)->text().contains("tcp-done.txt"),"Файловый отчёт");
            snapshot(window,"files");
            click(window,"Сетевые события");
            window.findChild<QLineEdit*>("eventSearch")->clear();
            auto* table = window.findChild<QTableWidget*>("events");
            require(table->isVisible() && table->rowCount() > 0, "События TCP");
            snapshot(window, "events");
            auto* search = window.findChild<QLineEdit*>("eventSearch");
            for (const auto* query : {"%", ".*", "';"}) {
                search->setText(query);
                for (int row = 0; row < table->rowCount(); ++row)
                    require(table->isRowHidden(row), "Поиск должен учитывать символы буквально");
            }
            window.findChild<QComboBox*>("eventOutcome")->setCurrentIndex(2);
            search->setText("refused");
            int visible = 0;
            for (int row = 0; row < table->rowCount(); ++row) {
                if (!table->isRowHidden(row)) {
                    ++visible;
                    require(table->item(row, 1)->text() == "connect", "Поиск по ошибке подключения");
                }
            }
            require(visible == 1, "Отбор ошибок");
            snapshot(window, "filter");
            QDir reports("reports/Оператор");
            click(window, "События в JSON");
            const auto paths = reports.entryList({"*.json"}, QDir::Files);
            require(paths.size() == 1, "Ожидается один файл JSON");
            QFile json(reports.filePath(paths.first()));
            struct stat info{};
            require(stat(QFile::encodeName(json.fileName()).constData(), &info) == 0 &&
                    (info.st_mode & 0777) == 0600, "Права на JSON");
            require(json.open(QIODevice::ReadOnly), "Чтение JSON");
            const auto rows = QJsonDocument::fromJson(json.readAll()).array();
            require(rows.size() == 1, "В JSON попали скрытые события");
            const auto event = rows.first().toObject();
            require(event["call"] == "connect" && !event["success"].toBool(true) &&
                    event["result"].toString().contains("ECONNREFUSED"), "Событие подключения");
            click(window, "Сохранить TXT");
            require(reports.entryList({"*.txt"}, QDir::Files).size() == 1, "Отчёт TXT");
            click(window, "Анализ файла");
            chooseExample(window, "test_udp");
            require(table->rowCount() == 0, "Сброс таблицы");
            run(window);
            require(table->rowCount() && table->item(0,2)->text() == "UDP", "События UDP");
            require(files->rowCount()==0 && tree->topLevelItemCount()==1 && !tree->topLevelItem(0)->childCount(), "Сброс данных TCP");
            click(window,"Сетевые события");
            snapshot(window, "udp");
            click(window, "Анализ файла");
            chooseExample(window, "test_files");
            snapshot(window,"select-files");
            run(window);
            require(table->rowCount()==0 && files->rowCount()==6 &&
                    tree->topLevelItemCount()==1, "Неожиданные события в файловом примере");
            auto* summary = window.findChild<QPlainTextEdit*>("summary");
            require(summary->toPlainText().contains("Анализ завершён."), "Запуск без сети ошибочно прерван");
            snapshot(window, "file-overview");
            click(window, "Анализ файла");
            chooseExample(window, "test_processes");
            run(window);
            require(table->rowCount()==0 && files->rowCount()==0 &&
                    tree->topLevelItemCount()==1 && tree->topLevelItem(0)->childCount()==2,
                    "Проверка двух дочерних процессов");
            click(window,"Дерево процессов");
            snapshot(window,"new-tree");
            click(window, "Журнал сеанса");
            snapshot(window, "journal");
            require(window.findChild<QPlainTextEdit*>("journal")->toPlainText().contains("test_tcp"), "Журнал");
        }
        click(window, "История");
        auto* records = window.findChild<QTableWidget*>("records");
        require(records->rowCount() >= 2, "История сеанса");
        snapshot(window, app.arguments().contains("--events") ? "dynamic-history" : "history");
        auto* query = window.findChild<QLineEdit*>("historySearch");
        query->setText("нет_такой_записи");
        require(window.findChild<QPlainTextEdit*>("historyPreview")->toPlainText().isEmpty(), "Пустая выборка");
        query->setText("test_tcp");
        require(window.findChild<QPlainTextEdit*>("historyPreview")->toPlainText().contains("test_tcp"),"Поиск отчёта");
        click(window, "Сохранить JSON");
        click(window, "Настройки");
        snapshot(window,"settings");
        auto* enabled = window.findChild<QCheckBox*>();
        require(enabled->isChecked(), "Галочка сохранения истории");
        const auto checked = enabled->grab().toImage();
        enabled->click();
        require(checked != enabled->grab().toImage(), "У состояний флажка одинаковое изображение");
        snapshot(window, "settings-off");
        click(window, "История");
        click(window, "Настройки");
        require(!enabled->isChecked(),"Настройка истории");
        click(window, "Выйти из профиля");
        require(window.result() == QDialog::Accepted, "Выход");
        Login registration(account);
        registration.show();
        auto* newName = registration.findChild<QLineEdit*>("name");
        auto* newPass = registration.findChild<QLineEdit*>("password");
        auto* confirm = registration.findChild<QLineEdit*>("repeat");
        require(newName->text().isEmpty() && newPass->text().isEmpty() && !confirm->isVisible(),
                "Остались данные прошлого входа");
        newName->setText("Оператор");
        newPass->setText(password);
        click(registration, "Создать профиль");
        require(newName->text().isEmpty() && newPass->text().isEmpty() && confirm->isVisible(),
                "Поля при переключении режима");
        snapshot(registration, "register");
        click(registration, "Вернуться ко входу");
        require(!confirm->isVisible(), "Возврат ко входу");
        click(registration, "Создать профиль");
        const auto otherPass = QUuid::createUuid().toString();
        newName->setText("Оператор");
        newPass->setText(otherPass);
        confirm->setText(otherPass);
        click(registration, "Создать профиль и войти");
        require(registration.isVisible() && registration.findChild<QLabel*>("error")->text().contains("занято"),
                "Нельзя перезаписать пароль другого человека");
        newName->setText("Второй");
        newPass->setText(otherPass);
        confirm->setText(otherPass);
        click(registration, "Создать профиль и войти");
        require(registration.result() == QDialog::Accepted, "Второй профиль");
        Window other(registration.profile());
        other.show();
        click(other, "История");
        require(other.findChild<QTableWidget*>("records")->rowCount() == 0 &&
                other.findChild<QCheckBox*>()->isChecked(), "Чужая история или настройки");
        click(other, "Выйти из профиля");
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
