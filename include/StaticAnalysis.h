#pragma once
#include "ClamAv.h"
#include <QStringList>
#include <QJsonObject>
#include <filesystem>
#include <optional>
#include <vector>

struct ElfInfo {
    QString format, machine, type, byteOrder, entry;
    int sections = 0;
    int segments = 0;
    QStringList libraries;
};

struct RuleHit {
    QString name;
    QString description;
};

struct StaticResult {
    QString filename, format;
    qint64 size = 0;
    QString sha256;
    std::optional<ElfInfo> elf;
    QString elfStatus;
    int ruleCount = 0;
    std::vector<RuleHit> hits;
    QString scanError;
    ClamResult clam;

    QString text() const;
    QJsonObject json() const;
};

inline constexpr int staticLimitMiB = 64;
QByteArray readSnapshot(const std::filesystem::path& path, int maxMiB);
StaticResult inspectFile(const std::filesystem::path& path, bool antivirus = false, const QString& databaseDir = {});
QString detectFormat(const QByteArray& data);
StaticResult inspectBytes(const QString& filename, QByteArray data);
