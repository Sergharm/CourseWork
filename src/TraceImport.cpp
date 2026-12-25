#include "Sandbox.h"
#include <QCryptographicHash>
#include <QElapsedTimer>
#include <algorithm>
#include <stdexcept>

namespace {
std::string readTrace(QByteArray data) {
    if (data.isEmpty() || !data.isValidUtf8() || data.contains('\0'))
        throw std::runtime_error("Нужен непустой текстовый журнал strace в UTF-8.");
    data.replace("\r\n", "\n");
    int lines = data.endsWith('\n') ? 0 : 1, length = 0;
    for (unsigned char ch : data) {
        if (ch == '\n') {
            if (++lines > 4096) throw std::runtime_error("В журнале больше 4096 строк.");
            length = 0;
        } else {
            if ((ch < 32 && ch != '\t') || ch == 127)
                throw std::runtime_error("В журнале найдены управляющие символы.");
            if (++length > 4096) throw std::runtime_error("Строка журнала длиннее 4096 байт.");
        }
    }
    return data.toStdString();
}
}

const Analysis& Sandbox::importTrace() {
    QElapsedTimer timer;
    timer.start();
    if (selected_.empty()) throw std::runtime_error("Сначала выберите журнал strace.");
    report_ = {};
    historyWarning_.clear();
    lastAnalysis_.reset();
    inspection_.reset();
    const auto info = fileInfo();
    if (!info.traceHeader)
        throw std::runtime_error("Не найден заголовок журнала strace с PID и временем. Для обычного файла выберите проверку без запуска.");
    if (!info.canImportTrace())
        throw std::runtime_error("Журнал strace превышает 2 МиБ. Для статической проверки файлов доступно до 64 МиБ.");
    const auto data = readSnapshot(selected_, traceLimitMiB);
    auto activity = parseActivity(readTrace(data), "Неизвестно", true);
    auto net = monitor_.parse(activity.networkLines);
    if (activity.files.empty() && net.events.empty() &&
        std::none_of(activity.processes.begin(), activity.processes.end(), [](const auto& p) {
            return p.parent || p.name != "Неизвестно";
        }))
        throw std::runtime_error("Не найдены поддерживаемые события strace. Проверьте формат и параметры записи.");
    // Не копируем исходные строки и диагностику strace в историю и отчёты.
    const auto skipped = activity.skipped + std::count(net.diagnostics.begin(), net.diagnostics.end(), '\n');
    auto& run = lastAnalysis_.emplace();
    run.traceHash = QString::fromLatin1(QCryptographicHash::hash(data, QCryptographicHash::Sha256).toHex());
    run.processes = std::move(activity.processes);
    run.files = std::move(activity.files);
    run.events = std::move(net.events);
    run.status = "Журнал strace разобран.";
    if (skipped)
        run.diagnostics = "Не распознано или не поддерживается вызовов: " + std::to_string(skipped) + ".";
    log(run.status + " Сетевых событий " + std::to_string(run.events.size()) + ". " + run.diagnostics);
    finish(timer.elapsed());
    return run;
}
