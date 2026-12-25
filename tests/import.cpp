#include "Sandbox.h"
#include <QDir>
#include <QFile>
#include <QTemporaryDir>
#include <QJsonDocument>
#include <iostream>

namespace {
void require(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}

void writeTrace(const QByteArray& data) {
    QFile file("input.trace");
    require(file.open(QIODevice::WriteOnly) && file.write(data) == data.size(), "Запись журнала");
}
}

int main() {
    QTemporaryDir tmp;
    if (!tmp.isValid() || !QDir::setCurrent(tmp.path())) return 1;
    try {
        Sandbox sandbox(tmp.path().toStdString(), {"Оператор", tmp.path()});
        writeTrace(
            "11 10:11:12.000001 execve(\"/bin/sh\", [\"private-argument\"], []) = 0\n"
            "11 10:11:12.000002 vfork( <unfinished ...>\n"
            "12 10:11:12.000003 execve(\"/usr/bin/curl\", [], [] <unfinished ...>\n"
            "11 10:11:12.000004 <... vfork resumed>) = 12\n"
            "12 10:11:12.000005 <... execve resumed>) = 0\n"
            "12 10:11:12.000006 write(3</tmp/demo>, \"private-content\", 15) = 15\n"
            "12 10:11:12.000007 socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) = 4\n"
            "12 10:11:12.000008 connect(4, {sin_port=htons(1), sin_addr=inet_addr(\"127.0.0.1\")}, 16) = -1 EINPROGRESS\n"
            "12 10:11:12.000009 getsockopt(4, SOL_SOCKET, SO_ERROR, [ECONNREFUSED], [4]) = 0\n"
            "12 10:11:12.000010 close(4) = 0\n"
            "12 10:11:12.000011 +++ exited with 7 +++\n");
        sandbox.select("input.trace");
        require(sandbox.fileInfo().canImportTrace() &&
                looksLikeTrace("\r\n91 03:04:05.001 socket(AF_INET, SOCK_STREAM, 0) = 4\r\n"),
                "Определение журнала по содержимому");
        const auto& run = sandbox.importTrace();
        require(!sandbox.inspection() && run.processes.size()==2 && run.processes[1].parent==11 &&
                run.processes[1].name=="curl" && run.processes[1].status=="Код 7", "Дерево процессов");
        require(run.events.size()==3 && run.events[1].address=="127.0.0.1" &&
                run.events[1].port=="1" && run.events[2].result.find("ECONNREFUSED")!=std::string::npos,
                "Сетевые вызовы и отложенная ошибка");
        require(run.files.size()==1 && run.files[0].path=="/tmp/demo", "Операция в /tmp");
        const auto& report = sandbox.report();
        require(run.events[1].pending() && !run.events[1].failed() && run.events[2].failed() &&
                run.events[2].success && report["networkErrors"].toInt()==1, "Отложенный отказ соединения");
        require(report["mode"]=="trace" && !report.contains("sha256") &&
                report["traceSha256"].toString().size()==64 && !QJsonDocument(report).toJson().contains("private-"),
                "Только метаданные и хеш трассы");
        auto reject = [&](const QByteArray& bytes) {
            writeTrace(bytes);
            try { sandbox.importTrace(); }
            catch (const std::runtime_error&) {
                require(!sandbox.lastAnalysis() && sandbox.report().isEmpty(), "Сброс результатов");
                return;
            }
            throw std::runtime_error("Ошибочно принят некорректный журнал");
        };
        reject("Это не трасса.");
        reject(QByteArray(20,0));
        reject(QByteArray(4097, 'a'));
        reject(QByteArray(2*1024*1024+1, 'a'));
        reject("11 10:11:12.000001 fork() = 2\n" + QByteArray(2*1024*1024, 'x'));
        require(sandbox.fileInfo().traceHeader && !sandbox.fileInfo().canImportTrace() &&
                sandbox.fileInfo().canInspect(), "Разные ограничения для журнала и статической проверки");
        reject("1 10:11:12.000001 fork() = 2\n2 10:11:12.000002 fork() = 1\n");
        reject("1 10:11:12.000001 unrelated(\"secret\") = 0\n");
        require(sandbox.history().load().records.size()==1, "Отказы не засоряют историю");
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
