#include "ClamAv.h"
#include <QDir>
#include <QFileInfo>
#include <QProcess>
#include <QRegularExpression>
#include <stdexcept>

QJsonObject ClamResult::json() const {
    return {{"status", status}, {"message", message}, {"signature", signature},
            {"source", status == "not_requested" ? QString{} : source}};
}

QStringList databaseFiles(const QString& directory) {
    QStringList files;
    if (directory.isEmpty()) return files;
    for (const auto& base : QStringList{"main", "daily", "bytecode"}) {
        QString path;
        for (const auto& ext : {".cvd", ".cld"}) {
            const QFileInfo file(QDir(directory), base + ext);
            if (!file.exists()) continue;
            if (file.isSymLink() || !file.isFile() || !file.isReadable() || file.size() < 512)
                throw std::runtime_error("Один из файлов баз недоступен или повреждён.");
            if (!path.isEmpty())
                throw std::runtime_error("Оставьте по одному файлу каждой базы, CVD или CLD.");
            path = file.absoluteFilePath();
        }
        if (path.isEmpty() && base != "bytecode")
            throw std::runtime_error("Выберите папку с main и daily в формате CVD или CLD.");
        if (!path.isEmpty()) files << path;
    }
    return files;
}

static ClamResult scan(const QByteArray& data, const QString& scanner, int timeoutMs, const QString& directory) {
    if (data.isEmpty()) return {"skipped", "Пустой файл. Проверка пропущена.", {}};
    QStringList options{"--stdout", "--no-summary", "--max-filesize=65M", "--max-scansize=128M",
                        "--max-scantime=0", "--alert-exceeds-max", "--alert-encrypted"};
    if (!directory.isEmpty()) {
        options << "--official-db-only=yes";
        try {
            for (const auto& file : databaseFiles(directory)) options << "--database=" + file;
        } catch (const std::runtime_error& error) {
            return {"error", QString::fromUtf8(error.what()), {}};
        }
    }
    QProcess process;
    QProcessEnvironment env;
    env.insert("LC_ALL", "C");
    env.insert("PATH", "/usr/bin:/bin");
    process.setProcessEnvironment(env);
    process.setProcessChannelMode(QProcess::MergedChannels);
    process.setWorkingDirectory("/");
    // Передаём снимок через stdin. Собственный таймер прерывает весь процесс,
    // поэтому превышение времени нельзя принять за ответ OK от движка.
    process.start(scanner, options << "-");
    if (!process.waitForStarted(3000))
        return {"unavailable", "Не удалось запустить clamscan. Установите clamav и clamav-freshclam.", {}};
    const auto accepted = process.write(data);
    process.closeWriteChannel();
    if (!process.waitForFinished(timeoutMs)) {
        process.kill();
        process.waitForFinished(2000);
        return {"error", "Проверка прервана или превышено время ожидания.", {}};
    }
    const auto output = QString::fromUtf8(process.readAll().left(16384)).trimmed();
    if (process.exitStatus() != QProcess::NormalExit)
        return {"error", "Сканер аварийно завершился. Проверьте объём свободной памяти.", {}};
    if (process.exitCode() == 1) {
        static const QRegularExpression found(R"((?:^|\n)stdin: ([^\r\n]{1,256}) FOUND(?:$|\n))");
        const auto name = found.match(output).captured(1);
        if (name.startsWith("Heuristics.Limits.Exceeded") || name.startsWith("Heuristics.Encrypted"))
            return {"partial", "Часть данных недоступна для проверки. " + name, name};
        if (!name.isEmpty())
            return {"detected", "Срабатывание " + name + ". Не запускайте файл.", name};
    }
    if (process.exitCode() != 0 || accepted != data.size() || process.bytesToWrite() ||
        process.error() == QProcess::WriteError)
        return {"error", "Проверка не завершена. Обновите базы через freshclam или выберите папку баз в настройках.", {}};
    if (output == "stdin: OK")
        return {"no_match", "Срабатываний по локальной базе нет. Это не гарантия безопасности.", {}};
    if (output.contains("outdated", Qt::CaseInsensitive) || output.contains("older than", Qt::CaseInsensitive))
        return {"partial", "Базы устарели. Обновите их через freshclam и повторите проверку.", {}};
    return {"partial", "Сканер вернул предупреждение или неполный ответ. Проверьте базы ClamAV.", {}};
}

ClamResult scanWithClamAv(const QByteArray& data, const QString& scanner, int timeoutMs, const QString& directory) {
    auto result = scan(data, scanner, timeoutMs, directory);
    if (!directory.isEmpty()) result.source = "folder";
    return result;
}
