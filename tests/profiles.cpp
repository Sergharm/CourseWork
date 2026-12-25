#include "Account.h"
#include "Sandbox.h"
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QTemporaryDir>
#include <QUuid>
#include <iostream>
#include <sys/stat.h>

static void check(bool valid, const char* message) {
    if (!valid) throw std::runtime_error(message);
}

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    umask(0077);
    QTemporaryDir tmp;
    if (!tmp.isValid() || !QDir::setCurrent(tmp.path())) return 1;
    qputenv("XDG_DATA_HOME", tmp.path().toUtf8());
    try {
        Account users;
        Profile alice, bob, login;
        const QString first = QUuid::createUuid().toString();
        const QString second = QUuid::createUuid().toString();
        check(!users.hasProfiles(), "Загрязнённый каталог");
        check(!users.authenticate(login, "../Ева", first, true, first).isEmpty(), "Путь в имени");
        check(users.authenticate(alice, "Анна", first, true, first).isEmpty(), "Регистрация Анны");
        check(users.authenticate(bob, "Борис", second, true, second).isEmpty(), "Регистрация Бориса");
        check(alice.directory != bob.directory, "Общая папка профилей");
        check(!users.authenticate(login, "АННА", second, true, second).isEmpty(), "Повторная регистрация");
        check(!users.authenticate(login, "Борис", first, false).isEmpty(), "Чужой пароль");
        check(users.authenticate(login, "анна", first, false).isEmpty() && login.name == "Анна", "Вход Анны");
        for (int i = 0; i < 5; ++i) {
            check(!users.authenticate(login, "Анна", second, false).isEmpty() &&
                  login.directory.isEmpty(), "После отказа остался активный профиль");
        }
        check(users.authenticate(login, "Анна", first, false).contains("Повторите вход"), "Блокировка");
        check(users.authenticate(login, "Борис", second, false).isEmpty(), "Блокировка чужого профиля");

        Sandbox a(".", alice), b(".", bob);
        QJsonObject report{{"file", "a.txt"}, {"text", "Проверка"}, {"date", "2026-01-01"}};
        a.history().append(report);
        a.history().setEnabled(false);
        check(b.history().load().enabled && b.history().load().records.isEmpty(), "Чужая история");
        b.history().append(report);
        b.history().clear();
        check(a.history().load().records.size() == 1 && !a.history().load().enabled, "Чужие настройки");
        const auto one = a.exportReport(report, ReportFormat::Text);
        const auto two = b.exportReport(report, ReportFormat::Json);
        check(one.parent_path() != two.parent_path(), "Общая папка выгрузок");
        check(QFile::link(alice.directory, "LinuxSandbox/profiles/user-евгений"), "Создание ссылки");
        bool blocked = false;
        try { users.authenticate(login, "Евгений", first, true, first); }
        catch (const std::runtime_error&) { blocked = true; }
        check(blocked && login.name.isEmpty(), "Ссылка вместо профиля");
        std::cout << "Два независимых профиля, повторный вход, блокировка, история и отчёты проверены.\n";
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
