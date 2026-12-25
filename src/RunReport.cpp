#include "Sandbox.h"
#include "History.h"
#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>

namespace {
QString q(const std::string& value) { return QString::fromStdString(value); }
QString field(const std::string& value) { return value.empty() ? "-" : q(value); }
}

void Sandbox::finish(qint64 elapsed) {
    const auto date = QDateTime::currentDateTime().toString(Qt::ISODateWithMs);
    const auto name = inspection_ ? inspection_->filename : q(selected_.filename().string());
    auto status = lastAnalysis_ ? q(lastAnalysis_->status)
        : inspection_->scanError.isEmpty() ? QString("Проверка завершена.") : inspection_->scanError;
    if (inspection_ && inspection_->clam.status != "not_requested") {
        const auto& av = inspection_->clam;
        if (av.status == "detected") status = "Срабатывание ClamAV";
        else if (av.status != "no_match") status = "Неполная проверка ClamAV";
        else if (inspection_->scanError.isEmpty()) status = "ClamAV без срабатываний";
    }
    report_ = inspection_ ? inspection_->json() : QJsonObject{};
    report_["file"] = name;
    report_["date"] = date;
    report_["durationMs"] = elapsed;
    report_["mode"] = lastAnalysis_ ? "dynamic" : "static";
    report_["status"] = status;
    QStringList lines{"LinuxSandbox " SANDBOX_VERSION "    " + date, status, QString("Время проверки: %1 мс").arg(elapsed)};
    if (lastAnalysis_) lines << QString("Процессов: %1    Файловых операций: %2    Сетевых событий: %3")
        .arg(lastAnalysis_->processes.size()).arg(lastAnalysis_->files.size()).arg(lastAnalysis_->events.size());
    if (inspection_) lines << "" << inspection_->text().section(QLatin1Char(10), 1);
    else lines << "Файл: " + name;
    if (lastAnalysis_) {
        const auto& run = *lastAnalysis_;
        if (!run.traceHash.isEmpty()) {
            report_["mode"] = "trace";
            report_["traceSha256"] = run.traceHash;
            lines << "SHA-256 журнала: " + run.traceHash
                  << "Источник событий — ранее записанный журнал strace. Программа не запускалась."
                  << "Время указано как в журнале. Из файловых операций показаны пути внутри /tmp.";
        }
        QJsonArray processes, files, network;
        lines << QString("Процессы (%1)").arg(run.processes.size());
        for (const auto& p : run.processes) {
            processes.append(QJsonObject{{"pid", p.pid}, {"parent", p.parent}, {"name", p.name},
                                          {"time", p.started}, {"status", p.status}});
            lines << QString("PID %1   %2   %3   %4   %5").arg(p.pid).arg(p.name,
                p.parent ? QString("Родитель %1").arg(p.parent) : "Основной процесс", p.started, p.status);
        }
        lines << "" << QString("Операции с файлами (%1)").arg(run.files.size());
        for (const auto& f : run.files) {
            files.append(QJsonObject{{"pid", f.pid}, {"time", f.time}, {"operation", f.action},
                {"path", f.path}, {"destination", f.destination}, {"success", f.success}, {"result", f.result}});
            const auto path = f.destination.isEmpty() ? f.path : f.path + " → " + f.destination;
            lines << QString("%1   PID %2   %3   %4   %5").arg(f.time).arg(f.pid).arg(f.action, path, f.result);
        }
        lines << "" << QString("Сетевые события (%1)").arg(run.events.size())
              << "PID\tВызов\tПротокол\tIP\tПорт\tСтатус\tРезультат";
        int errors = 0;
        for (const auto& e : run.events) {
            if (e.failed()) ++errors;
            network.append(QJsonObject{{"pid", e.pid}, {"call", q(e.call)}, {"protocol", q(e.protocol)},
                {"ip", q(e.address)}, {"port", e.port.empty() ? QJsonValue{} : QJsonValue(q(e.port).toInt())},
                {"success", e.success}, {"outcome", e.outcome()}, {"result", q(e.result)}});
            lines << QStringList{QString::number(e.pid), q(e.call), field(e.protocol), field(e.address),
                field(e.port), QString::fromUtf8(e.outcome()).toUpper(), q(e.result)}.join('\t');
        }
        report_["networkErrors"] = errors;
        report_["processes"] = processes;
        report_["files"] = files;
        report_["network"] = network;
        if (!run.diagnostics.empty()) {
            report_["diagnostics"] = q(run.diagnostics);
            lines << "" << "Диагностика" << q(run.diagnostics);
        }
    }
    report_["text"] = lines.join('\n') + '\n';
    historyWarning_.clear();
    try {
        history_.append(report_);
    } catch (const std::exception& e) {
        historyWarning_ = "История не обновлена. " + QString::fromUtf8(e.what());
        log(historyWarning_.toStdString());
    }
}

std::filesystem::path Sandbox::exportReport(const QJsonObject& report, ReportFormat format) {
    if (report.isEmpty()) throw std::runtime_error("Выберите отчёт.");
    auto data = report;
    const auto text = data.take("text").toString();
    const auto content = format == ReportFormat::Text ? text.toUtf8() : QJsonDocument(data).toJson();
    const auto path = reports_.save(content.toStdString(), format);
    log("Сохранён сводный отчёт " + path.string());
    return path;
}
