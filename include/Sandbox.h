#pragma once

#include "Account.h"
#include "History.h"
#include "Activity.h"
#include "Event.h"
#include "IsolationManager.h"
#include "NetworkMonitor.h"
#include "ProcessManager.h"
#include "ReportManager.h"
#include "StaticAnalysis.h"

#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <vector>

struct FileInfo {
    std::filesystem::path path;
    std::uintmax_t size;
    bool executable;
    std::string type;
    bool traceHeader = false;
    bool canInspect() const { return size <= staticLimitMiB * 1024u * 1024u; }
    bool canImportTrace() const { return traceHeader && size <= traceLimitMiB * 1024u * 1024u; }
};

struct Sample {
    std::filesystem::path path;
    std::string title;
};

struct Analysis {
    std::string status;
    std::vector<Event> events;
    std::vector<ProcessInfo> processes;
    std::vector<FileOperation> files;
    std::string diagnostics;
    QString traceHash;
};

class Sandbox {
public:
    Sandbox(std::filesystem::path binaryDirectory, const Profile& profile);
    const HistoryStore& history() const { return history_; }
    void select(const std::filesystem::path& path);
    const std::filesystem::path& selected() const;
    FileInfo fileInfo() const;
    std::vector<Sample> samples() const;
    void checkSelection() const;
    const Analysis& analyze();
    const Analysis& importTrace();
    const StaticResult& inspect(bool antivirus = false, const QString& databaseDir = {});
    const std::optional<StaticResult>& inspection() const { return inspection_; }
    std::filesystem::path saveInspection(ReportFormat format);
    const std::optional<Analysis>& lastAnalysis() const;
    const std::vector<std::string>& journal() const;
    std::filesystem::path saveReport();
    const QJsonObject& report() const { return report_; }
    const QString& historyWarning() const { return historyWarning_; }
    std::filesystem::path exportReport(const QJsonObject& report, ReportFormat format);
    std::filesystem::path saveEventsJson(const std::function<bool(int)>& visible);

private:
    void log(const std::string& message);
    void finish(qint64 elapsed);
    QJsonObject report_;
    QString historyWarning_;

    std::filesystem::path binaryDirectory_;
    std::filesystem::path selected_;
    std::optional<Analysis> lastAnalysis_;
    std::optional<StaticResult> inspection_;
    std::vector<std::string> journal_;
    ProcessManager process_;
    IsolationManager isolation_;
    NetworkMonitor monitor_;
    HistoryStore history_;
    ReportManager reports_;
};
