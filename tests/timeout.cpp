#include "AllowedTests.h"
#include "IsolationManager.h"
#include "ProcessManager.h"

#include <chrono>
#include <iostream>
#include <string_view>

int main() {
    using namespace std::chrono;
    auto args = IsolationManager{}.command();
    // Задержка на первом socket внутри штатной изоляции.
    if (args.size() < 2 || args.back() != "/sample" || args[args.size()-2] != "--")
        return 2;
    args.insert(args.end() - 2, {"-e", "inject=socket:delay_enter=8s:when=1"});
    const std::string_view tcp{reinterpret_cast<const char*>(allowed::sample_tcp), sizeof allowed::sample_tcp};
    const auto start = steady_clock::now();
    const auto result = ProcessManager{}.run(args, tcp, seconds{5});
    const auto elapsed = duration_cast<milliseconds>(steady_clock::now() - start);
    std::cout << "Ожидание " << elapsed.count() << " мс, код " << result.exitCode << '\n';
    if (!result.timedOut || elapsed < seconds{5} || elapsed >= seconds{8} || result.exitCode != 137) {
        std::cerr << result.output;
        return 1;
    }
}
