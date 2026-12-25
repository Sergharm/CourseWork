#include "ClamAv.h"
#include <QCoreApplication>
#include <QFile>
#include <QTemporaryDir>
#include <iostream>

namespace {
void require(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}

void write(const QString& path, const QByteArray& contents) {
    QFile f(path);
    require(f.open(QIODevice::WriteOnly | QIODevice::Truncate) && f.write(contents) == contents.size()
            && f.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner), "Подготовка теста");
}
}

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    QTemporaryDir tmp;
    if (!tmp.isValid()) return 1;
    const auto scanner = tmp.filePath("scan");
    try {
        require(scanWithClamAv("", scanner).status == "skipped", "Пустой файл");
        require(scanWithClamAv("abc", scanner).status == "unavailable", "Нет сканера");
        const auto missing = scanWithClamAv("abc", scanner, 1000, tmp.path());
        require(missing.status == "error" && missing.source == "folder", "Нет баз. Запрещён тихий переход на системные");
        write(tmp.filePath("main.cvd"), QByteArray(512, 'X'));
        write(tmp.filePath("daily.cld"), QByteArray(512, 'X'));
        write(tmp.filePath("other.ndb"), QByteArray(512, 'X'));
        const auto databases = databaseFiles(tmp.path());
        require(databases.size() == 2 && databases.front().endsWith("main.cvd") &&
                databases.back().endsWith("daily.cld"), "Только заданные имена баз");
        if (argc == 2)
            require(scanWithClamAv("abc", QString::fromLocal8Bit(argv[1]), 5000, tmp.path()).status != "no_match",
                    "Повреждённые базы нельзя принять за успешную проверку");
        write(tmp.filePath("daily.cvd"), QByteArray(512, 'X'));
        require(scanWithClamAv("abc", scanner, 1000, tmp.path()).status == "error", "Дубликаты баз");
        write(scanner, "#!/bin/sh\ncat >/dev/null\necho 'stdin: OK'\nexit 2\n");
        require(scanWithClamAv("abc", scanner).status == "error", "Ошибка важнее ответа OK");
        write(scanner, "#!/bin/sh\ncat >/dev/null\necho 'stdin: Heuristics.Encrypted.Zip FOUND'\nexit 1\n");
        require(scanWithClamAv("abc", scanner).status == "partial", "Зашифрованный архив");
        write(scanner, "#!/bin/sh\nexec sleep 10\n");
        require(scanWithClamAv("abc", scanner, 100).status == "error", "Остановка по таймеру");
        const auto marker = QByteArray("LinuxSandbox_marker_13");
        if (argc == 2) {
            // Реальный движок, своя безвредная сигнатура, интернет и системные базы не нужны.
            write(tmp.filePath("test.ndb"), "Sandbox.TestMarker:0:*:" + marker.toHex() + "\n");
            require(QFile::link(QString::fromLocal8Bit(argv[1]), tmp.filePath("clamscan")), "Ссылка на clamscan");
            write(scanner, "#!/bin/sh\ncd \"$(dirname \"$0\")\" || exit 2\nexec ./clamscan --database=test.ndb \"$@\"\n");
        } else {
            write(scanner, "#!/bin/sh\nif grep -aq LinuxSandbox_marker_13; then\n"
                  "echo 'stdin: Sandbox.TestMarker.UNOFFICIAL FOUND'; exit 1\nfi\necho 'stdin: OK'\n");
        }
        QByteArray bytes(1024 * 1024, 0);
        require(scanWithClamAv(bytes, scanner).status == "no_match", "Поток без сигнатуры");
        const auto hit = scanWithClamAv(bytes + marker, scanner);
        require(hit.status == "detected" && hit.signature.contains("Sandbox.TestMarker") &&
                hit.json()["status"] == "detected", "Сигнатура в конце двоичного потока");
        std::cout << hit.message.toStdString() << '\n';
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
