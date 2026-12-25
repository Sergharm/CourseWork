#include <sys/wait.h>
#include <unistd.h>

int main() {
    // Только родитель продолжает цикл. Обоих потомков будет видно в дереве.
    for (int i = 0; i < 2; ++i) {
        const auto child = fork();
        if (child < 0) return 1;
        if (child == 0) _exit(0);
        int status = 0;
        if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
            return 2;
    }
    return 0;
}
