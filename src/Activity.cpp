#include "Activity.h"
#include <QMap>
#include <QRegularExpression>
#include <QSet>
#include <stdexcept>
#include <utility>

namespace {
const QRegularExpression traceRow(R"(^(\d+)\s+(\d\d:\d\d:\d\d\.\d+)\s+(.+)$)");

void recordFile(Activity& activity, int pid, const QString& time, const QString& call,
                const QString& args, const QString& result) {
    // Показываем только работу образца с отдельной временной ФС.
    // Данные read/write в отчёт не попадают. Путь берём из декодированного fd.
    static const QRegularExpression fd(R"(^\d+<(/tmp/[^>]+)>)");
    static const QRegularExpression quoted(R"re("(/tmp/[^"]+)")re");
    const bool io = call == "read" || call == "write";
    auto m = (io ? fd : quoted).match(args);
    if (!m.hasMatch()) return;
    QString action, destination;
    if (io) action = call == "read" ? "Чтение" : "Запись";
    else if (call == "unlink" || call == "unlinkat") action = "Удаление";
    else if (call == "rename") {
        action = "Переименование";
        destination = quoted.match(args, m.capturedEnd()).captured(1);
    } else {
        const bool exclusive = args.contains("O_CREAT") && args.contains("O_EXCL");
        action = exclusive ? "Создание" : "Открытие";
    }
    const bool ok = !result.startsWith('-');
    const auto detail = !ok ? result.section(' ', 1, 1)
                           : io ? result.section(' ', 0, 0) + " байт" : QString("Успех");
    activity.files.push_back({pid, time, action, m.captured(1), destination, detail, ok});
}
}

// Имена журналов произвольны. Для подсказки проверяем начало записи, при импорте — все строки.
bool looksLikeTrace(const QByteArray& prefix) {
    if (prefix.isEmpty() || prefix.contains('\0')) return false;
    for (const auto& line : prefix.split('\n')) {
        if (line.isEmpty() || line == "\r") continue;
        return traceRow.match(QString::fromUtf8(line)).hasMatch();
    }
    return false;
}

Activity parseActivity(const std::string& trace, const QString& sample, bool imported) {
    static const QRegularExpression syscall(R"(^(\w+)\((.*)\)\s+=\s+(.+)$)");
    static const QRegularExpression resumed(R"(^<\.\.\. (\w+) resumed>(.*)$)");
    static const QRegularExpression executable(R"rx(^"([^"]+)")rx");
    static const QSet<QString> socketCalls{"socket","socketpair","connect","bind","listen","accept",
        "accept4","sendto","recvfrom","sendmsg","recvmsg","sendmmsg","recvmmsg","shutdown",
        "getsockname","getpeername","setsockopt","getsockopt","send","recv"};
    QMap<int, ProcessInfo> processes;
    QMap<int, QString> pending;
    Activity activity;
    for (const auto& raw : QString::fromStdString(trace).split('\n', Qt::SkipEmptyParts)) {
        const auto parts = traceRow.match(raw);
        if (!parts.hasMatch()) {
            if (imported) throw std::runtime_error("Ожидается журнал strace с PID и временем. Используйте -f -tt -yy -o.");
            activity.networkLines += raw.toStdString() + "\n";
            continue;
        }
        const int pid = parts.captured(1).toInt();
        if (imported && pid <= 0) throw std::runtime_error("В журнале неверный PID.");
        const auto time = parts.captured(2);
        auto line = parts.captured(3);
        auto& current = processes[pid];
        if (!current.pid) current = {pid, 0, sample, time, "Нет данных"};
        if (line.startsWith("+++ exited with ")) {
            current.status = "Код " + line.section(' ', 3, 3);
            continue;
        }
        if (line.startsWith("+++ killed by ")) {
            current.status = line.section(' ', 3, 3);
            continue;
        }
        if (line.startsWith("--- ")) continue;
        if (line.endsWith("<unfinished ...>")) {
            pending[pid] = line.section("<unfinished ...>", 0, 0).trimmed();
            continue;
        }
        const auto continuation = resumed.match(line);
        if (continuation.hasMatch() && pending.contains(pid))
            line = pending.take(pid) + continuation.captured(2);
        const auto fields = syscall.match(line);
        if (!fields.hasMatch()) {
            if (imported) { ++activity.skipped; continue; }
            activity.networkLines += line.toStdString() + "\n";
            continue;
        }
        const auto call = fields.captured(1);
        const auto args = fields.captured(2);
        const auto result = fields.captured(3);
        if (call == "execve") {
            if (imported && result == "0") {
                const auto name = executable.match(args).captured(1).section('/', -1);
                if (!name.isEmpty()) current.name = name.left(120);
            }
        } else if (call == "clone" || call == "clone3" || call == "fork" || call == "vfork") {
            const int child = result.section(' ', 0, 0).toInt();
            if (child > 0 && child != pid) {
                auto& node = processes[child];
                if (!node.pid) node = {child, 0, sample, time, "Нет данных"};
                node.parent = pid;
            }
        } else if (call == "open" || call == "openat" || call == "creat" ||
                   call == "read" || call == "write" || call == "rename" || call == "unlink" || call == "unlinkat") {
            recordFile(activity, pid, time, call, args, result);
        } else if (socketCalls.contains(call)) {
            const auto entry = std::to_string(pid) + " " + line.toStdString();
            if (imported && entry.size() > 1024) ++activity.skipped;
            else activity.networkLines += entry + "\n";
        } else if (imported) ++activity.skipped;
    }
    if (imported) {
        if (processes.size() > 256) throw std::runtime_error("В журнале больше 256 процессов.");
        // Произвольный журнал может описывать цикл. В таком случае дерево не строим.
        for (const auto& p : std::as_const(processes)) {
            int depth = 0;
            for (int id = p.parent; id; id = processes.value(id).parent)
                if (++depth >= processes.size()) throw std::runtime_error("В дереве процессов найден цикл.");
        }
        activity.skipped += pending.size();
    }
    for (const auto& p : processes) activity.processes.push_back(p);
    if (!imported && !pending.isEmpty()) activity.networkLines += "В трассе остались незавершённые вызовы.\n";
    return activity;
}
