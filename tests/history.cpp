#include "History.h"
#include "Sandbox.h"
#include <QTemporaryDir>
#include <QJsonDocument>
#include <QFile>
#include <iostream>
#include <sys/stat.h>

static void check(bool valid, const char* message) {
    if (!valid) throw std::runtime_error(message);
}

int main() {
    umask(0077);
    QTemporaryDir tmp;
    if (!tmp.isValid() || !QDir::setCurrent(tmp.path()) || !QDir().mkdir("LinuxSandbox")) return 1;
    qputenv("XDG_DATA_HOME", tmp.path().toUtf8());
    try {
        QFile sample("example.run");
        check(sample.open(QIODevice::WriteOnly), "Создание образца");
        sample.write("#!/bin/bash\n# LINUXSANDBOX_DEMO_V1\n");
        sample.close();
        Sandbox sandbox(".", {"Проверка", tmp.path() + "/LinuxSandbox"});
        sandbox.select("example.run");
        sandbox.inspect();
        auto h = sandbox.history().load();
        check(h.records.size()==1 && h.records.first().toObject()["format"]=="Скрипт bash", "Запись");
        const auto report = h.records.first().toObject();
        check(!report["text"].toString().contains(tmp.path()), "Путь в истории");
        check(sample.remove(), "Удаление временного образца");
        QFile json(QString::fromStdString(sandbox.exportReport(report, ReportFormat::Json).string()));
        check(json.open(QIODevice::ReadOnly), "Экспорт");
        check(QJsonDocument::fromJson(json.readAll()).object()["sha256"]==report["sha256"], "Хеш");
        for (int i=0; i<52; ++i) {
            auto item = report;
            item["file"] = QString::number(i);
            sandbox.history().append(item);
        }
        sandbox.history().setEnabled(false);
        sandbox.history().append(report);
        h = sandbox.history().load();
        check(!h.enabled && h.records.size()==50 && h.records.first().toObject()["file"]=="51" &&
              h.records.last().toObject()["file"]=="2", "Глубина и порядок истории");
        sandbox.history().clear();
        check(sandbox.history().load().records.isEmpty() && !sandbox.history().load().enabled, "Очистка");
        struct stat st{};
        check(!stat("LinuxSandbox/history.json", &st) && (st.st_mode&0777)==0600, "Права");
        QFile broken("LinuxSandbox/history.json");
        check(broken.open(QIODevice::WriteOnly), "Открытие истории");
        broken.write("?");
        broken.close();
        try { sandbox.history().append(report); return 1; } catch (const std::runtime_error&) {}
        check(broken.size()==1, "Повреждённая история перезаписана");
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
