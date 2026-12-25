#include <fcntl.h>
#include <sys/wait.h>
#include "FileDescriptor.h"

#include <cerrno>
#include <cstdio>

#include <netinet/in.h>
#include <sys/socket.h>

static int exchange() {
    const auto fail = [](const char* operation) {
        std::perror(operation);
        return 1;
    };

    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    {
        const FileDescriptor listener(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
        const FileDescriptor client(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
        if (listener.get() < 0 || client.get() < 0) return fail("socket TCP");
        if (bind(listener.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) < 0)
            return fail("bind TCP");
        socklen_t length = sizeof(address);
        if (getsockname(listener.get(), reinterpret_cast<sockaddr*>(&address), &length) < 0)
            return fail("getsockname TCP");
        if (listen(listener.get(), 1) < 0) return fail("listen TCP");
        if (connect(client.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) < 0)
            return fail("connect TCP");
        sockaddr_in peer{};
        length = sizeof(peer);
        const FileDescriptor server(accept(listener.get(), reinterpret_cast<sockaddr*>(&peer), &length));
        if (server.get() < 0) return fail("accept TCP");

        constexpr char sent = 'T';
        char received = 0;
        if (send(client.get(), &sent, 1, MSG_NOSIGNAL) != 1) return fail("send TCP");
        if (recv(server.get(), &received, 1, 0) != 1 || received != sent) return 1;
    }

    // После закрытия слушающего сокета ожидается отказ на том же порту.
    const FileDescriptor retry(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    if (retry.get() < 0) return fail("socket TCP");
    if (connect(retry.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0) {
        std::fputs("TCP: ожидался отказ подключения\n", stderr);
        return 1;
    }
    return errno == ECONNREFUSED ? 0 : fail("повторный connect TCP");
}

// Рабочий процесс выполняет обмен и записывает результат в отдельный /tmp.
// Родитель проверяет содержимое, переименовывает и удаляет файл.
int main() {
    constexpr char path[] = "/tmp/tcp-result.txt";
    constexpr char done[] = "/tmp/tcp-done.txt";
    constexpr char record[] = "TCP OK\n";
    const auto worker = fork();
    if (worker < 0) return 1;
    if (worker == 0) {
        if (exchange() != 0) return 1;
        const FileDescriptor output(open(path, O_CREAT | O_EXCL | O_WRONLY, 0600));
        return write(output.get(), record, sizeof(record)-1) == sizeof(record)-1 ? 0 : 1;
    }
    int status = 0;
    if (waitpid(worker, &status, 0) != worker || !WIFEXITED(status) || WEXITSTATUS(status)) return 1;
    {
        const FileDescriptor input(open(path, O_RDONLY | O_NOFOLLOW));
        char data[sizeof(record)]{};
        if (read(input.get(), data, sizeof(data)) != sizeof(record)-1) return 1;
        for (size_t i = 0; i < sizeof(record)-1; ++i)
            if (data[i] != record[i]) return 1;
    }
    return rename(path, done) == 0 && unlink(done) == 0 ? 0 : 1;
}
