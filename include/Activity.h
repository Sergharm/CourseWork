#pragma once
#include <QString>
#include <vector>

struct ProcessInfo {
    int pid = 0, parent = 0;
    QString name, started, status;
};

struct FileOperation {
    int pid;
    QString time, action, path, destination, result;
    bool success;
};

struct Activity {
    std::vector<ProcessInfo> processes;
    std::vector<FileOperation> files;
    std::string networkLines;
    int skipped = 0;
};

inline constexpr int traceLimitMiB = 2;
bool looksLikeTrace(const QByteArray& prefix);
Activity parseActivity(const std::string& trace, const QString& sample, bool imported = false);
