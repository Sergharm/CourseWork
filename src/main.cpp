#include "Gui.h"
#include <QApplication>
#include <QMessageBox>
#include "Account.h"
#include "ConsoleUI.h"
#include "Sandbox.h"
#include <QCoreApplication>
#include <iostream>
#include <termios.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {
QString readLine(const char* label, bool secret = false) {
    std::cout << label << std::flush;
    termios old{};
    const bool hide = secret && isatty(STDIN_FILENO);
    if (hide) {
        if (tcgetattr(STDIN_FILENO, &old)) throw std::runtime_error("Ошибка терминала.");
        auto mode = old;
        mode.c_lflag &= ~ECHO;
        if (tcsetattr(STDIN_FILENO, TCSANOW, &mode)) throw std::runtime_error("Ошибка терминала.");
    }
    std::string input;
    const bool ok = bool(std::getline(std::cin, input));
    if (hide) {
        tcsetattr(STDIN_FILENO, TCSANOW, &old);
        std::cout << '\n';
    }
    if (!ok) throw std::runtime_error("Ввод прерван.");
    return QString::fromStdString(input);
}

int console(bool registerUser) {
    Account account;
    const bool create = registerUser || !account.hasProfiles();
    std::cout << (create ? "Создание профиля. Пароль от 12 до 128 символов.\n" : "Вход в программу. Новый профиль: --console --register\n");
    const auto name = readLine("Имя: ");
    const auto password = readLine("Пароль: ", true);
    const auto repeat = create ? readLine("Повторите пароль: ", true) : QString{};
    Profile profile;
    const auto error = account.authenticate(profile, name.trimmed(), password, create, repeat);
    if (!error.isEmpty()) {
        std::cerr << error.toStdString() << '\n';
        return 1;
    }
    Sandbox sandbox(std::filesystem::canonical("/proc/self/exe").parent_path(), profile);
    ConsoleUI(sandbox).run();
    return 0;
}
}

int main(int argc, char** argv) {
    umask(0077);
    try {
        if (argc >= 2 && std::string(argv[1]) == "--console") {
            if (argc > 3 || (argc == 3 && std::string(argv[2]) != "--register")) return 1;
            const bool registerUser = argc == 3;
            QCoreApplication app(argc, argv);
            return console(registerUser);
        }
        QApplication app(argc, argv);
        setupStyle();
        try {
            Account account;
            for (;;) {
                Login login(account);
                if (login.exec() != QDialog::Accepted) break;
                Window window(login.profile());
                if (window.exec() != QDialog::Accepted) break;
            }
        } catch (const std::exception& e) {
            QMessageBox::critical(nullptr, "Ошибка запуска", QString::fromUtf8(e.what()));
            return 1;
        }
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Не удалось запустить LinuxSandbox. " << error.what() << '\n';
        return 1;
    }
}
