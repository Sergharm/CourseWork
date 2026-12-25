#include "History.h"
#include <QFile>
#include <QJsonDocument>
#include <QLockFile>
#include <QSaveFile>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

namespace {
constexpr int limit = 50;
constexpr int maxSize = 12 * 1024 * 1024;

QString historyPath(const QString& dir) {
    struct stat s{};
    if (lstat(QFile::encodeName(dir).constData(), &s) || !S_ISDIR(s.st_mode) ||
        (s.st_mode & 0077) || s.st_uid != geteuid())
        throw std::runtime_error("Проверьте права на каталог профиля.");
    return dir + "/history.json";
}

template<class Change>
void update(const QString& dir, Change change) {
    const auto path = historyPath(dir);
    QLockFile lock(path + ".lock");
    if (!lock.tryLock(300)) throw std::runtime_error("История занята. Повторите попытку.");
    auto history = HistoryStore(dir).load();
    if (!change(history)) return;
    QJsonObject data{{"enabled", history.enabled}, {"records", history.records}};
    const auto bytes = QJsonDocument(data).toJson(QJsonDocument::Compact);
    QSaveFile file(path);
    if (bytes.size() > maxSize || !file.open(QIODevice::WriteOnly) ||
        !file.setPermissions(QFile::ReadOwner | QFile::WriteOwner) ||
        file.write(bytes) != bytes.size() || !file.commit())
        throw std::runtime_error("Не удалось сохранить историю.");
}
}

History HistoryStore::load() const {
    QFile file(historyPath(directory_));
    struct stat s{};
    if (lstat(QFile::encodeName(file.fileName()).constData(), &s)) {
        if (errno == ENOENT) return {};
        throw std::runtime_error("История недоступна.");
    }
    if (!S_ISREG(s.st_mode) || s.st_uid != geteuid() || (s.st_mode & 0077) ||
        s.st_size > maxSize || !file.open(QIODevice::ReadOnly))
        throw std::runtime_error("Проверьте владельца, размер и права файла истории.");
    const auto data = QJsonDocument::fromJson(file.read(maxSize+1)).object();
    const auto entries = data["records"].toArray();
    if (!data["enabled"].isBool() || !data["records"].isArray() || entries.size() > limit)
        throw std::runtime_error("Повреждён файл истории. Сохраните его копию и обратитесь к администратору.");
    for (const auto& entry : entries) {
        const auto report = entry.toObject();
        if (!report["file"].isString() || !report["text"].isString() || !report["date"].isString())
            throw std::runtime_error("Повреждён отчёт в истории.");
    }
    return {data["enabled"].toBool(), entries};
}

void HistoryStore::append(const QJsonObject& report) const {
    update(directory_, [&](History& h) {
        if (!h.enabled) return false;
        h.records.prepend(report);
        while (h.records.size() > limit) h.records.removeLast();
        return true;
    });
}

void HistoryStore::setEnabled(bool enabled) const {
    update(directory_, [enabled](History& h) { h.enabled = enabled; return true; });
}

void HistoryStore::clear() const {
    update(directory_, [](History& h) { h.records = {}; return true; });
}
