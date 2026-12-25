#include "ReportManager.h"
#include "FileDescriptor.h"

#include <cerrno>
#include <stdexcept>
#include <system_error>

#include <sys/stat.h>
#include <unistd.h>

namespace {
void privateDirectory(const std::filesystem::path& dir) {
    if (mkdir(dir.c_str(), 0700) && errno != EEXIST)
        throw std::system_error(errno, std::generic_category(), "Создание папки отчётов");
    struct stat s{};
    if (lstat(dir.c_str(), &s) || !S_ISDIR(s.st_mode) || s.st_uid != geteuid() || (s.st_mode & 0077))
        throw std::runtime_error("Проверьте владельца и права доступа к папке отчётов.");
}
}

ReportManager::ReportManager(const std::string& user) {
    if (user.empty() || user == "." || user == ".." || user.find('/') != std::string::npos)
        throw std::runtime_error("Недопустимое имя профиля.");
    directory_ = std::filesystem::path("reports") / user;
}

std::filesystem::path ReportManager::save(const std::string& text, ReportFormat format) const {
    privateDirectory(directory_.parent_path());
    privateDirectory(directory_);
    const bool json = format == ReportFormat::Json;
    auto filename = (directory_ / (json ? "events-XXXXXX.json" : "analysis-XXXXXX.txt")).string();
    auto* path = filename.data();
    const FileDescriptor file(mkstemps(path, json ? 5 : 4));
    if (file.get() < 0) {
        throw std::system_error(errno, std::generic_category(), "Создание отчёта");
    }

    std::size_t offset = 0;
    while (offset < text.size()) {
        const auto written = write(file.get(), text.data() + offset, text.size() - offset);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) {
            const int error = written < 0 ? errno : EIO;
            unlink(path);
            throw std::system_error(error, std::generic_category(), "Запись отчёта");
        }
        offset += static_cast<std::size_t>(written);
    }
    return path;
}
