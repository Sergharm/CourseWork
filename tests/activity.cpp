#include "Activity.h"
#include <iostream>

int main() {
    const auto trace = parseActivity(
        "5 10:11:12.000001 execve(\"/sample\", [], []) = 0\n"
        "5 10:11:12.000002 clone(flags=SIGCHLD <unfinished ...>\n"
        "6 10:11:12.000003 write(3</tmp/demo>, \"secret\", 6) = 6\n"
        "5 10:11:12.000004 <... clone resumed>) = 6\n"
        "6 10:11:12.000005 connect(3, {}, 1) = -1 ECONNREFUSED\n"
        "6 10:11:12.000006 +++ exited with 0 +++\n"
        "5 10:11:12.000007 openat(AT_FDCWD, \"/usr/lib/libc.so\", O_RDONLY) = 3\n"
        "5 10:11:12.000008 unlink(\"/tmp/demo\") = -1 ENOENT (No such file)\n", "sample");
    if (trace.processes.size()!=2 || trace.processes[1].parent!=5 ||
        trace.processes[1].status!="Код 0" || trace.files.size()!=2 ||git push -u -f origin main
        trace.files[0].path!="/tmp/demo" || trace.files[0].result!="6 байт" ||
        trace.files[1].success || trace.files[1].result!="ENOENT" ||
        trace.networkLines!="6 connect(3, {}, 1) = -1 ECONNREFUSED\n") return 1;
    std::cout << "Разделение событий и восстановление дочернего процесса проверены.\n";
}
