#pragma once
#include <QString>

// После входа окну и ядру нужны только имя и каталог, без пароля и его хеша.
struct Profile {
    QString name;
    QString directory;
};

class Account {
public:
    Account();
    bool hasProfiles() const;
    // Пустая строка означает успех. При любой ошибке профиль остаётся пустым.
    QString authenticate(Profile& profile, const QString& name, const QString& password,
                         bool create, const QString& confirmation = {}) const;
private:
    QString root_;
};
