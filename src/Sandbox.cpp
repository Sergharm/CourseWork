#include <QElapsedTimer>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include "Sandbox.h"
#include "AllowedTests.h"
#include "FileDescriptor.h"

#include <array>
#include <cerrno>
#include <chrono>
#include <ctime>
#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <string_view>

#include <fcntl.h>
#include <sys/stat.h>

namespace fs = std::filesystem;

namespace {
constexpr auto timeLimit = std::chrono::seconds(5);

void verifyFile(const fs::path& path, std::string_view expected) {
    const FileDescriptor file(open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
    struct stat info{};
    if (file.get() < 0 || fstat(file.get(), &info) < 0 || !S_ISREG(info.st_mode) ||
        info.st_size < 0 || static_cast<std::uintmax_t>(info.st_size) != expected.size()) {
        throw std::runtime_error("Файл отличается от бинарника, собранного вместе с LinuxSandbox.");
    }

    std::array<char, 4096> buffer{};
    for (;;) {
        const auto count = read(file.get(), buffer.data(), buffer.size());
        if (count < 0 && errno == EINTR) continue;
        if (count == 0 && expected.empty()) return;
        if (count <= 0 || expected.substr(0, count) != std::string_view(buffer.data(), count)) {
            throw std::runtime_error("Не удалось подтвердить содержимое тестового файла.");
        }
        expected.remove_prefix(static_cast<std::size_t>(count));
    }
}

// Запускаем только встроенную копию, даже если на диске файл подменили после сверки.
std::string_view approvedBytes(const fs::path& directory, const FileInfo& info) {
    for (const auto& sample : allowed::examples) {
        if (info.path != directory / sample.file) continue;
        if (!info.executable) throw std::runtime_error("Тестовый файл не имеет права на исполнение.");
        const std::string_view bytes{reinterpret_cast<const char*>(sample.bytes), sample.size};
        verifyFile(info.path, bytes);
        return bytes;
    }
    throw std::runtime_error("Разрешены только учебные примеры этой сборки. Другие файлы можно проверить без запуска.");
}

std::string timestamp() {
    const auto now = std::time(nullptr);
    std::tm local{};
    localtime_r(&now, &local);
    std::ostringstream text;
    text << std::put_time(&local, "%Y-%m-%d %H:%M:%S %z");
    return text.str();
}
}

Sandbox::Sandbox(fs::path binaryDirectory, const Profile& profile)
    : binaryDirectory_(std::move(binaryDirectory)), history_(profile.directory),
      reports_(profile.name.toStdString()) {
    if (profile.name.isEmpty() || profile.directory.isEmpty())
        throw std::runtime_error("Сначала войдите в профиль.");
    log("Сеанс LinuxSandbox v" SANDBOX_VERSION " начат.");
}

std::vector<Sample> Sandbox::samples() const {
    std::vector<Sample> result;
    for (const auto& sample : allowed::examples)
        result.push_back({binaryDirectory_ / sample.file, sample.title});
    return result;
}

void Sandbox::checkSelection() const {
    approvedBytes(binaryDirectory_, fileInfo());
}

void Sandbox::select(const fs::path& path) {
    if (path.empty()) throw std::runtime_error("Укажите путь к файлу.");
    std::error_code error;
    const auto resolved = fs::canonical(path, error);
    if (error == std::errc::no_such_file_or_directory) {
        throw std::runtime_error("Файл по указанному пути не найден.");
    }
    if (error) throw std::runtime_error("Не удалось открыть указанный путь.");
    if (!fs::is_regular_file(resolved)) throw std::runtime_error("Ожидается обычный файл.");
    if (access(resolved.c_str(), R_OK) != 0) throw std::runtime_error("Файл недоступен для чтения.");

    selected_ = resolved;
    report_ = {};
    historyWarning_.clear();
    lastAnalysis_.reset();
    inspection_.reset();
    log("Выбран файл " + selected_.string());
}

const fs::path& Sandbox::selected() const { return selected_; }

FileInfo Sandbox::fileInfo() const {
    if (selected_.empty()) throw std::runtime_error("Сначала выберите файл.");
    const FileDescriptor file(open(selected_.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
    struct stat info{};
    if (file.get() < 0 || fstat(file.get(), &info) < 0 || !S_ISREG(info.st_mode)) {
        throw std::runtime_error("Выбранный файл недоступен для чтения.");
    }
    std::array<char, 4096> magic{};
    ssize_t count;
    do {
        count = read(file.get(), magic.data(), magic.size());
    } while (count < 0 && errno == EINTR);
    if (count < 0) throw std::runtime_error("Не удалось прочитать заголовок файла.");
    const QByteArray prefix(magic.data(), count);
    return {selected_, static_cast<std::uintmax_t>(info.st_size),
            access(selected_.c_str(), X_OK) == 0, detectFormat(prefix).toStdString(), looksLikeTrace(prefix)};
}

const Analysis& Sandbox::analyze() {
    QElapsedTimer timer;
    timer.start();
    inspection_.reset();
    lastAnalysis_.emplace();
    auto& analysis = *lastAnalysis_;
    try {
        const auto info = fileInfo();
        const auto approved = approvedBytes(binaryDirectory_, info);
        inspection_ = inspectBytes(QString::fromStdString(info.path.filename().string()),
                                   QByteArray(approved.data(), approved.size()));
        const auto command = isolation_.command();
        log("Начат анализ " + info.path.filename().string() + " через Bubblewrap и strace.");
        const auto result = process_.run(command, approved, timeLimit);
        auto activity = parseActivity(result.output, QString::fromStdString(info.path.filename().string()));
        analysis.processes = std::move(activity.processes);
        analysis.files = std::move(activity.files);
        auto trace = monitor_.parse(activity.networkLines);
        analysis.events = std::move(trace.events);
        analysis.diagnostics = std::move(trace.diagnostics);
        if (result.timedOut) {
            analysis.status = "Превышен лимит в 5 секунд. Анализ остановлен.";
        } else if (result.exitCode != 0) {
            analysis.status = "Анализ прерван. Код завершения " + std::to_string(result.exitCode) + '.';
        } else if (analysis.processes.empty()) {
            analysis.status = "В трассе не удалось распознать процессы.";
        } else {
            analysis.status = "Анализ завершён.";
        }
    } catch (const std::exception& error) {
        analysis.status = std::string("Запуск отклонён. ") + error.what();
    }

    log(analysis.status + " Сетевых событий " + std::to_string(analysis.events.size()) + '.');
    if (!analysis.diagnostics.empty()) log(analysis.diagnostics);
    finish(timer.elapsed());
    return analysis;
}

const std::optional<Analysis>& Sandbox::lastAnalysis() const { return lastAnalysis_; }
const std::vector<std::string>& Sandbox::journal() const { return journal_; }

void Sandbox::log(const std::string& message) {
    journal_.push_back('[' + timestamp() + "] " + message);
}

fs::path Sandbox::saveReport() {
    if (!lastAnalysis_ || selected_.empty()) {
        throw std::runtime_error("Выберите файл и запустите анализ перед сохранением отчёта.");
    }
    std::ostringstream report;
    report << report_["text"].toString().toStdString() << "\nЖурнал сеанса\n";
    for (const auto& entry : journal_) report << entry << '\n';
    const auto path = reports_.save(report.str());
    log("Сохранён отчёт " + path.string());
    return path;
}

fs::path Sandbox::saveEventsJson(const std::function<bool(int)>& visible) {
    if (!lastAnalysis_) throw std::runtime_error("Сначала запустите анализ.");
    QJsonArray rows;
    auto string = [](const std::string& value) {
        return value.empty() ? QJsonValue{} : QJsonValue(QString::fromStdString(value));
    };
    int index = 0;
    for (const auto& event : lastAnalysis_->events) {
        if (!visible(index++)) continue;
        rows.append(QJsonObject{
            {"pid", event.pid ? QJsonValue(event.pid) : QJsonValue{}},
            {"call", string(event.call)}, {"protocol", string(event.protocol)},
            {"ip", string(event.address)}, {"port", event.port.empty() ? QJsonValue{} :
                  QJsonValue(QString::fromStdString(event.port).toInt())},
            {"success", event.success}, {"outcome", event.outcome()}, {"result", string(event.result)}});
    }
    const auto path = reports_.save(QJsonDocument(rows).toJson().toStdString(), ReportFormat::Json);
    log("Сохранены события " + path.string());
    return path;
}

const StaticResult& Sandbox::inspect(bool antivirus, const QString& databaseDir) {
    QElapsedTimer timer;
    timer.start();
    report_ = {};
    historyWarning_.clear();
    lastAnalysis_.reset();
    inspection_.reset();
    if (selected_.empty()) throw std::runtime_error("Сначала выберите файл.");
    try {
        inspection_ = inspectFile(selected_, antivirus, databaseDir);
        const auto& data = *inspection_;
        if (antivirus) log("ClamAV. " + data.clam.message.toStdString());
        log("Статическая проверка. SHA-256 " + data.sha256.toStdString() +
            (data.scanError.isEmpty() ? ". Совпадений YARA: " + std::to_string(data.hits.size())
                                      : ". " + data.scanError.toStdString()));
        finish(timer.elapsed());
        return data;
    } catch (const std::exception& e) {
        log(std::string("Статическая проверка прервана. ") + e.what());
        throw;
    }
}

fs::path Sandbox::saveInspection(ReportFormat format) {
    if (!inspection_) throw std::runtime_error("Сначала выполните статическую проверку.");
    const auto content = format == ReportFormat::Text ? inspection_->text().toUtf8()
                                                      : QJsonDocument(inspection_->json()).toJson();
    const auto path = reports_.save(content.toStdString(), format);
    log("Сохранена статическая проверка " + path.string());
    return path;
}
