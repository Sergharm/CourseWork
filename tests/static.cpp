#include "Sandbox.h"
#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QTemporaryDir>
#include <iostream>
#include <sys/stat.h>

namespace {
void require(bool ok, const char* text) {
    if (!ok) throw std::runtime_error(text);
}
void writeFile(const QByteArray& contents) {
    QFile f("пример.txt");
    require(f.open(QIODevice::WriteOnly) && f.write(contents) == contents.size(), "Запись примера");
}
}

int main(int argc, char** argv) {
    QTemporaryDir tmp;
    if (argc != 2 || !tmp.isValid() || !QDir::setCurrent(tmp.path())) return 1;
    qputenv("XDG_DATA_HOME", tmp.path().toUtf8());
    try {
        const std::filesystem::path sample(argv[1]);
        Sandbox sandbox(sample.parent_path(), {"Проверка", tmp.path()});
        require(detectFormat(QByteArray("#!/bin/bash\n") + QByteArray(3, 0)).contains("bash с двоичными"),
                "Определение скрипта с вложенными данными");
        require(detectFormat("#!/usr/bin/env bash\necho ok") == "Скрипт bash", "Скрипт с env");
        writeFile("abc");
        sandbox.select("пример.txt");
        const auto& abc = sandbox.inspect();
        require(abc.sha256 == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                "SHA-256 для abc");
        require(!abc.elf && abc.scanError.isEmpty() && abc.hits.empty() && abc.ruleCount == 4,
                "Текст без совпадений");
        writeFile("");
        require(sandbox.inspect().sha256 == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "Пустой файл");
        writeFile(QByteArray::fromHex("7f454c46"));
        require(!sandbox.inspect().elf && sandbox.inspection()->elfStatus.contains("повреждён"),
                "Усечённый ELF");
        writeFile("LINUXSANDBOX_DEMO_V1\nhttps://example.invalid/demo\n");
        require(sandbox.inspect().hits.size() == 2, "Контрольные метки");
        require(!sandbox.lastAnalysis(), "Статическая проверка не запускает образец");
        const auto path = sandbox.saveInspection(ReportFormat::Json);
        QFile json(QString::fromStdString(path.string()));
        struct stat st{};
        require(!stat(path.c_str(), &st) && (st.st_mode & 0777) == 0600, "Права отчёта");
        require(json.open(QIODevice::ReadOnly), "Чтение отчёта");
        const auto object = QJsonDocument::fromJson(json.readAll()).object();
        require(object["yara"].toObject()["matches"].toArray().size() == 2 &&
                object["elf"].isNull() && object["sha256"].toString().size() == 64, "Структура JSON");
        QFile big("пример.txt");
        require(big.resize(64 * 1024 * 1024 + 1), "Создание большого файла");
        bool blocked = false;
        try { sandbox.inspect(); } catch (const std::runtime_error&) { blocked = true; }
        require(blocked && !sandbox.inspection(), "Лимит размера и сброс предыдущего результата");
        sandbox.select(sample);
        const auto& tcp = sandbox.inspect();
        require(tcp.elf && tcp.elf->machine == "x86-64" && tcp.elf->format == "ELF64" &&
                tcp.elf->sections > 0 && tcp.elf->segments > 0 &&
                tcp.elf->libraries.contains("libc.so.6"), "Заголовок и зависимости ELF");
        require(!tcp.hits.empty() && tcp.hits.front().name == "ELF_Network", "Правило ELF_Network");
        std::cout << tcp.text().toStdString();
        sandbox.select("пример.txt");
        require(!sandbox.inspection(), "Сброс при смене файла");
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
