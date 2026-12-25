#include "Account.h"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLockFile>
#include <QRegularExpression>
#include <QSaveFile>
#include <QStandardPaths>
#include <sodium.h>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

namespace {
void requirePrivate(const QString& path, bool directory) {
    struct stat s{};
    if (lstat(QFile::encodeName(path).constData(), &s) != 0 || s.st_uid != geteuid()
        || (s.st_mode & 0077) || (directory ? !S_ISDIR(s.st_mode) : !S_ISREG(s.st_mode)))
        throw std::runtime_error("Проверьте владельца и права доступа к профилю.");
}

void save(const QString& path, const QJsonObject& account) {
    QSaveFile file(path);
    const auto data = QJsonDocument(account).toJson();
    if (!file.open(QIODevice::WriteOnly) ||
        !file.setPermissions(QFile::ReadOwner | QFile::WriteOwner) ||
        file.write(data) != data.size() || !file.commit())
        throw std::runtime_error("Не удалось сохранить профиль.");
}

bool privateEntry(const QString& path, bool directory) {
    struct stat s{};
    if (lstat(QFile::encodeName(path).constData(), &s) == 0) {
        requirePrivate(path, directory);
        return true;
    }
    if (errno == ENOENT) return false;
    throw std::runtime_error("Не удалось открыть профиль.");
}

QJsonObject readAccount(const QString& path) {
    requirePrivate(path, false);
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly) || file.size() > 4096)
        throw std::runtime_error("Не удалось прочитать профиль.");
    const auto data = QJsonDocument::fromJson(file.read(4097)).object();
    if (data["name"].toString().isEmpty())
        throw std::runtime_error("Повреждён профиль.");
    return data;
}

QString loginKey(const QString& name) {
    return name.normalized(QString::NormalizationForm_C).toCaseFolded();
}
}

Account::Account() {
    if (sodium_init() < 0) throw std::runtime_error("Не удалось загрузить libsodium.");
    const auto base = QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation);
    root_ = base + "/LinuxSandbox";
    if (!QDir::isAbsolutePath(base) || !QDir().mkpath(root_))
        throw std::runtime_error("Не удалось создать каталог профиля.");
    requirePrivate(root_, true);
    if (!QDir().mkpath(root_ + "/profiles"))
        throw std::runtime_error("Не удалось создать папку пользователей.");
    requirePrivate(root_ + "/profiles", true);
}

bool Account::hasProfiles() const {
    const QDir users(root_ + "/profiles");
    return privateEntry(root_ + "/account.json", false) ||
           !users.entryList({"user-*"}, QDir::Dirs | QDir::NoDotAndDotDot).isEmpty();
}

QString Account::authenticate(Profile& profile, const QString& name, const QString& password,
                              bool create, const QString& confirmation) const {
    profile = {};
    static const QRegularExpression validName(R"(^[\p{L}\p{N}_.-]{3,32}\z)");
    const QString denied = "Неверное имя или пароль.";
    if (!validName.match(name).hasMatch())
        return create ? QString("Имя должно содержать от 3 до 32 букв, цифр или знаков _ . -") : denied;
    const auto key = loginKey(name);
    const auto users = root_ + "/profiles";
    requirePrivate(root_, true);
    requirePrivate(users, true);
    const auto userDir = users + "/user-" + key;
    // Профиль 1.0 остаётся на месте. Его историю открывает только прежний владелец.
    const auto oldFile = root_ + "/account.json";
    const bool legacy = !privateEntry(userDir, true) && privateEntry(oldFile, false) &&
                        loginKey(readAccount(oldFile)["name"].toString()) == key;
    const auto dir = legacy ? root_ : userDir;
    const auto path = dir + "/account.json";
    QLockFile lock(legacy ? oldFile + ".lock" : users + "/." + key + ".lock");
    if (!lock.tryLock(500)) return "Профиль занят. Повторите попытку.";
    const bool registered = legacy || privateEntry(dir, true);
    const bool lengthOk = password.size() <= 128 && password.toUcs4().size() >= 12;
    if (create) {
        if (registered) return "Это имя уже занято. Войдите в профиль или выберите другое имя.";
        if (!name.contains(QRegularExpression(R"([\p{L}\p{N}])")))
            return "В имени нужна хотя бы одна буква или цифра.";
        if (!lengthOk || password.trimmed().isEmpty())
            return "Введите пароль длиной от 12 до 128 символов.";
        if (password != confirmation) return "Пароли не совпадают.";
        auto bytes = password.toUtf8();
        char hash[crypto_pwhash_STRBYTES]{};
        const int result = crypto_pwhash_str_alg(hash, bytes.constData(), bytes.size(),
            crypto_pwhash_OPSLIMIT_INTERACTIVE, crypto_pwhash_MEMLIMIT_INTERACTIVE,
            crypto_pwhash_ALG_ARGON2ID13);
        sodium_memzero(bytes.data(), bytes.size());
        if (result != 0) return "Не удалось создать профиль. Проверьте доступную память.";
        if (!QDir().mkdir(dir)) throw std::runtime_error("Не удалось создать каталог пользователя.");
        try {
            requirePrivate(dir, true);
            save(path, {{"name", name}, {"hash", QString::fromLatin1(hash)}, {"failures", 0}, {"until", 0}});
        } catch (...) {
            QDir().rmdir(dir); // Удаляется только созданная здесь пустая папка.
            throw;
        }
        profile = {name, dir};
        return {};
    }
    if (!registered) return denied;
    auto data = readAccount(path);
    const QString registeredName = data.value("name").toString();
    if (!validName.match(registeredName).hasMatch() || loginKey(registeredName) != key)
        throw std::runtime_error("Имя в профиле не соответствует его каталогу.");
    const auto hash = data.value("hash").toString().toLatin1();
    if (!hash.startsWith("$argon2id$") || hash.size() >= crypto_pwhash_STRBYTES ||
        crypto_pwhash_str_needs_rehash(hash.constData(), crypto_pwhash_OPSLIMIT_INTERACTIVE,
                                      crypto_pwhash_MEMLIMIT_INTERACTIVE) != 0 ||
        data.value("name").toString().isEmpty() || !data.value("until").isDouble() ||
        !data.value("failures").isDouble())
        throw std::runtime_error("Профиль повреждён или имеет несовместимый формат.");
    const auto now = QDateTime::currentSecsSinceEpoch();
    const auto wait = data.value("until").toInteger() - now;
    if (wait > 0) return QString("Повторите вход через %1 с.").arg(wait);

    auto bytes = lengthOk ? password.toUtf8() : QByteArray{};
    const bool correct = crypto_pwhash_str_verify(hash.constData(), bytes.constData(), bytes.size()) == 0;
    sodium_memzero(bytes.data(), bytes.size());
    if (!correct || !lengthOk) {
        const int attempts = data.value("failures").toInt() + 1;
        data["failures"] = attempts >= 5 ? 0 : attempts;
        if (attempts >= 5) data["until"] = now + 30;
        save(path, data);
        return attempts >= 5 ? "Повторите вход через 30 с." : "Неверное имя или пароль.";
    }
    data["failures"] = 0;
    data["until"] = 0;
    save(path, data);
    profile = {registeredName, dir};
    return {};
}
