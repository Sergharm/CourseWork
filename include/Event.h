#pragma once

#include <string>

struct Event {
    int pid;
    std::string call;
    std::string protocol;
    std::string address;
    std::string port;
    std::string result;
    bool success;

    // Успех системного вызова getsockopt не означает успех соединения.
    bool pending() const {
        return call == "connect" && result.find("EINPROGRESS") != std::string::npos;
    }
    bool failed() const {
        return (!success && !pending()) ||
               (call == "getsockopt" && result.find("SO_ERROR=E") != std::string::npos);
    }
    const char* outcome() const {
        return pending() ? "Ожидание" : failed() ? "Ошибка" : "Успех";
    }
};
