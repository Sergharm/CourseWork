#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QProcess>
#include <QSet>
#include <QTemporaryDir>
#include <QUuid>

#include <iostream>
#include <stdexcept>
#include <sys/stat.h>

namespace {
void require(bool ok, const QString& error) {
    if (!ok) throw std::runtime_error(error.toStdString());
}

QString readPrivate(const QString& path) {
    struct stat s{};
    require(stat(QFile::encodeName(path).constData(), &s) == 0 &&
            (s.st_mode & 0777) == 0600, "Неверные права доступа " + path);
    QFile file(path);
    require(file.open(QIODevice::ReadOnly), "Ошибка чтения " + path);
    return QString::fromUtf8(file.readAll());
}

// Сценарий работает в собственном временном каталоге с отдельным профилем.
const QString profile = "data/LinuxSandbox/profiles/user-оператор/account.json";
const QString password = QUuid::createUuid().toString();

QString session(const QString& app, QStringList commands, bool invalid = false) {
    QStringList input{"Оператор", invalid ? QString("ошибка") : password};
    if (!QFile::exists(profile)) input << password;
    input << commands;
    QProcess process;
    process.setProcessChannelMode(QProcess::MergedChannels);
    process.start(app, {"--console"});
    require(process.waitForStarted(), process.errorString());
    process.write((input.join('\n') + '\n').toUtf8());
    process.closeWriteChannel();
    require(process.waitForFinished(12000), "Истекло время проверки меню");
    const auto text = QString::fromUtf8(process.readAll());
    require(process.exitStatus() == QProcess::NormalExit &&
            process.exitCode() == (invalid ? 1 : 0), text);
    if (!invalid) require(text.contains("Сеанс завершён."), text);
    return text;
}

void offline(const QString& app, const QString& tcp) {
    const QString name = "файл с пробелами";
    QFile plain(name);
    require(plain.open(QIODevice::WriteOnly) && plain.write("test") == 4, name);
    plain.close();
    const auto text = session(app, {"?", "2", "1", "нет-файла", "1", ".", "1", name,
        "3", "5", "6", "6", "1", tcp, "2", "4", "5"});
    for (const auto& fragment : QStringList{"v" SANDBOX_VERSION, "Некорректная команда", "Сначала выберите",
            "не найден", "Ожидается обычный файл", "Разрешены только", "Тип: ELF", tcp,
            QString("Размер: %1 байт").arg(QFileInfo(tcp).size()), "Сначала запустите анализ"})
        require(text.contains(fragment), "Нет сообщения " + fragment);
    require(text.section("Журнал сеанса", -1).contains(name), "Журнал потерян");
    const auto files = QDir("reports/Оператор").entryList({"*.txt"}, QDir::Files);
    require(files.size() == 2, "Ожидалось два разных отчёта");
    for (const auto& file : files) {
        const auto report = readPrivate("reports/Оператор/" + file);
        require(report.contains("Запуск отклонён") && report.contains("Журнал сеанса"), report);
    }
    const auto data = readPrivate(profile);
    require(!data.contains(password) && data.contains("$argon2id$"), "Формат учётных данных");

    const auto local = QDir::current().absoluteFilePath("LinuxSandbox");
    QFile copy("test_tcp");
    require(QFile::copy(app, local) && QFile::copy(tcp, copy.fileName()), "Копирование");
    require(copy.setPermissions(QFile::ReadOwner | QFile::WriteOwner), "Изменение прав");
    require(session(local, {"1", "test_tcp", "3", "0"}).contains("права на исполнение"), "Права");
    require(copy.open(QIODevice::ReadWrite) && copy.seek(copy.size() - 1), "Чтение копии");
    char byte{};
    require(copy.getChar(&byte) && copy.seek(copy.size() - 1) && copy.putChar(byte ^ 1), "Запись копии");
    copy.close();
    require(copy.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner), "Права копии");
    require(session(local, {"1", "test_tcp", "3", "0"}).contains("подтвердить содержимое"), "Подмена");
    for (int i = 0; i < 6; ++i) {
        const auto error = session(app, {"3"}, true);
        require(error.contains(i < 4 ? "Неверное имя или пароль" : "Повторите вход") &&
                !error.contains("Запустить анализ"), "Ограничение попыток входа");
    }
    std::cout << "Вход, права, меню, подмена, журнал и два отчёта проверены.\n";
}

void isolated(const QString& app, const QString& base, const QString& timeout) {
    QProcess check;
    check.start("/usr/bin/bwrap", {"--unshare-all", "--die-with-parent", "--new-session",
        "--cap-drop", "ALL", "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib64", "/lib64", "--proc", "/proc", "--dev", "/dev",
        "--", "/usr/bin/cat", "/proc/net/dev"});
    require(check.waitForFinished(5000), "Ошибка запуска Bubblewrap");
    require(check.exitStatus() == QProcess::NormalExit && check.exitCode() == 0,
            QString::fromUtf8(check.readAllStandardError()));
    QStringList interfaces;
    for (const auto& line : QString::fromUtf8(check.readAllStandardOutput()).split('\n'))
        if (line.contains(':')) interfaces << line.section(':', 0, 0).trimmed();
    require(interfaces == QStringList{"lo"}, "Ожидается только lo");
    std::cout << "В контейнере доступен только lo" << std::endl;
    for (const auto& proto : QStringList{"TCP", "UDP"}) {
        const auto sample = base + "/test_" + proto.toLower();
        const auto text = session(app, {"1", sample, "3", "4", "5", "6", "10", "0"});
        require(text.contains("Анализ завершён."), text);
        const auto path = text.section("Отчёт сохранён: ", -1).section('\n', 0, 0);
        const auto report = readPrivate(path);
        QSet<QString> good;
        int count = 0;
        bool refused = false;
        for (const auto& line : report.split('\n')) {
            const auto row = line.split('\t');
            if (row.first().toInt() <= 0) continue;
            require(row.size() == 7 && row[2] == proto &&
                    (row[3] == "-" || row[3] == "127.0.0.1"), line);
            ++count;
            if (row[5] == "УСПЕХ") good.insert(row[1]);
            if (row[1] == "connect" && row[5] == "ОШИБКА" && row[6].contains("ECONNREFUSED"))
                refused = true;
        }
        for (const auto& call : {"socket", "bind", "sendto", "recvfrom"})
            require(good.contains(call), report);
        if (proto == "TCP")
            require(good.contains("listen") && good.contains("connect") &&
                    (good.contains("accept") || good.contains("accept4")) && refused, report);
        const auto jsonPath = text.section("Сводный отчёт: ", -1).section('\n', 0, 0);
        const auto saved = QJsonDocument::fromJson(readPrivate(jsonPath).toUtf8()).object();
        const auto processes = saved["processes"].toArray();
        const auto files = saved["files"].toArray();
        const auto network = saved["network"].toArray();
        require(saved["sha256"].toString().size() == 64 && saved["durationMs"].toInt()>0 &&
                network.size()==count && saved["elf"].isObject(), "Сводный отчёт");
        if (proto == "TCP") {
            require(processes.size()==2 && files.size()==6 && saved["networkErrors"].toInt()==1, report);
            const int root = processes.first().toObject().value("pid").toInt();
            const auto worker = processes.last().toObject();
            require(worker["parent"]==root && worker["pid"]==network.first().toObject()["pid"] &&
                    files.first().toObject()["pid"]==worker["pid"] && files.last().toObject()["pid"]==root, report);
            QStringList operations;
            for (const auto& file : files) operations << file.toObject()["operation"].toString();
            require(operations==QStringList{"Создание","Запись","Открытие","Чтение","Переименование","Удаление"}, report);
        } else require(processes.size()==1 && files.isEmpty(), report);
        std::cout << proto.toStdString() << " " << count << " событий, права 0600" << std::endl;
    }
    for (const auto& name : QStringList{"test_files", "test_processes"}) {
        const auto text = session(app, {"1", base + "/" + name, "3", "10", "0"});
        const auto path = text.section("Сводный отчёт: ", -1).section('\n', 0, 0);
        const auto data = QJsonDocument::fromJson(readPrivate(path).toUtf8()).object();
        const auto files = data["files"].toArray();
        const auto procs = data["processes"].toArray();
        require(data["file"] == name && data["status"] == "Анализ завершён." &&
                data["network"].isArray() && data["network"].toArray().isEmpty(), text);
        if (name == "test_files") {
            require(procs.size()==1 && files.size()==6 &&
                    files[1].toObject()["result"]==files[3].toObject()["result"] &&
                    files[4].toObject()["destination"]==files[5].toObject()["path"], text);
        } else {
            require(procs.size()==3 && files.isEmpty(), text);
            const auto pid = procs[0].toObject()["pid"].toInt();
            require(pid > 0 && procs[1].toObject()["parent"]==pid && procs[2].toObject()["parent"]==pid, text);
        }
        std::cout << name.toStdString() << "  процессов " << procs.size()
                  << ", файловых операций " << files.size() << ", сетевых событий 0\n";
    }
    require(QProcess::execute(timeout, {}) == 0, "Ошибка проверки тайм-аута");
}
}

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    QTemporaryDir tmp;
    if (argc < 2 || !tmp.isValid() || !QDir::setCurrent(tmp.path())) return 1;
    qputenv("XDG_DATA_HOME", (tmp.path() + "/data").toUtf8());
    const auto program = app.arguments()[1];
    const auto base = QFileInfo(program).absolutePath();
    try {
        if (argc == 2) offline(program, base + "/test_tcp");
        else isolated(program, base, app.arguments()[2]);
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
