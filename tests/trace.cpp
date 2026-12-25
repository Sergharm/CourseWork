#include "NetworkMonitor.h"

#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <iostream>

namespace {
QJsonArray fields(const Event& event) {
    return {event.pid, QString::fromStdString(event.call), QString::fromStdString(event.protocol),
            QString::fromStdString(event.address), QString::fromStdString(event.port),
            QString::fromStdString(event.result), event.success};
}

bool check(const QJsonObject& sample) {
    const auto lines = sample.value("lines").toArray();
    if (lines.isEmpty()) return false;
    std::string input;
    for (const auto& line : lines)
        input += line.toString().toStdString() + '\n';

    const auto trace = NetworkMonitor{}.parse(input);
    QJsonArray rows;
    for (const auto& event : trace.events) rows.append(fields(event));
    if (rows == sample.value("events").toArray() &&
        trace.diagnostics == sample.value("diagnostics").toString().toStdString()) return true;

    std::cerr << "События: " << QJsonDocument(rows).toJson(QJsonDocument::Compact).toStdString()
              << "\nДиагностика: " << trace.diagnostics << '\n';
    return false;
}
}

int main(int argc, char** argv) {
    if (argc != 2) return 1;
    const QDir folder(QString::fromLocal8Bit(argv[1]));
    int total = 0;
    int failed = 0;
    for (const auto& name : folder.entryList({"*.json"}, QDir::Files, QDir::Name)) {
        QFile file(folder.filePath(name));
        if (!file.open(QIODevice::ReadOnly)) {
            std::cerr << file.errorString().toStdString() << '\n';
            return 1;
        }
        const auto cases = QJsonDocument::fromJson(file.readAll()).object();
        if (cases.isEmpty()) {
            std::cerr << "Не удалось прочитать проверки из " << name.toStdString() << '\n';
            return 1;
        }
        for (auto it = cases.begin(); it != cases.end(); ++it) {
            ++total;
            if (!check(it.value().toObject())) {
                ++failed;
                std::cerr << name.toStdString() << " / " << it.key().toStdString() << '\n';
            }
        }
    }
    std::cout << "Проверено примеров: " << total << ", ошибок: " << failed << '\n';
    return total == 0 || failed != 0 ? 1 : 0;
}
