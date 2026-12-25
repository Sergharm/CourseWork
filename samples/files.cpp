#include "FileDescriptor.h"
#include <cstdio>
#include <fcntl.h>
#include <string_view>
#include <unistd.h>

// Измените эту строку и пересоберите проект. В отчёте изменится число записанных байт.
int main() {
    constexpr std::string_view text = "Hello, sandbox!\n";
    constexpr char path[] = "/tmp/note.txt";
    constexpr char saved[] = "/tmp/saved.txt";
    {
        FileDescriptor out(open(path, O_WRONLY | O_CREAT | O_EXCL, 0600));
        if (out.get() < 0 || write(out.get(), text.data(), text.size()) != static_cast<ssize_t>(text.size()))
            return 1;
    }
    {
        FileDescriptor in(open(path, O_RDONLY | O_NOFOLLOW));
        char buffer[text.size() + 1]{};
        if (in.get() < 0 || read(in.get(), buffer, sizeof(buffer)) != static_cast<ssize_t>(text.size()))
            return 2;
        if (std::string_view(buffer, text.size()) != text) return 3;
    }
    if (rename(path, saved) != 0) return 4;
    return unlink(saved) == 0 ? 0 : 5;
}
