#include "StaticAnalysis.h"
#include "FileDescriptor.h"
#include "LocalRules.h"

#include <QCryptographicHash>
#include <QJsonArray>
#include <QMimeDatabase>
#include <QRegularExpression>
#include <gelf.h>
#include <yara.h>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <stdexcept>
#include <sys/stat.h>

// Все проверки получают одну копию файла. Повторно путь не открывается.
QByteArray readSnapshot(const std::filesystem::path& path, int maxMiB) {
    FileDescriptor file(open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW));
    struct stat before{}, after{};
    if (file.get() < 0 || fstat(file.get(), &before) || !S_ISREG(before.st_mode))
        throw std::runtime_error("Выберите доступный обычный файл.");
    if (before.st_size < 0 || before.st_size > qint64(maxMiB) * 1024 * 1024)
        throw std::runtime_error("Размер файла превышает " + std::to_string(maxMiB) + " МиБ.");
    QByteArray data;
    data.reserve(before.st_size);
    char block[65536];
    for (;;) {
        const auto n = read(file.get(), block, sizeof block);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) throw std::runtime_error("Не удалось прочитать файл.");
        if (!n) break;
        if (data.size() + n > before.st_size)
            throw std::runtime_error("Размер файла изменился. Повторите проверку.");
        data.append(block, n);
    }
    if (fstat(file.get(), &after) || data.size() != before.st_size ||
        before.st_size != after.st_size || before.st_mtim.tv_sec != after.st_mtim.tv_sec ||
        before.st_mtim.tv_nsec != after.st_mtim.tv_nsec)
        throw std::runtime_error("Файл изменился при чтении. Повторите проверку.");
    return data;
}

namespace {
QString machine(int code) {
    switch (code) {
        case EM_X86_64: return "x86-64";
        case EM_386: return "x86";
        case EM_AARCH64: return "AArch64";
        case EM_ARM: return "ARM";
        case EM_RISCV: return "RISC-V";
        case EM_MIPS: return "MIPS";
        default: return QString("Код %1").arg(code);
    }
}

QString objectType(int code) {
    switch (code) {
        case ET_EXEC: return "EXEC · программа";
        case ET_DYN: return "DYN · библиотека или PIE";
        case ET_REL: return "REL · объектный файл";
        case ET_CORE: return "CORE · дамп памяти";
        default: return QString("Код %1").arg(code);
    }
}

bool fits(quint64 offset, quint64 length, quint64 size) {
    return offset <= size && length <= size - offset;
}

// Используем только таблицы в самом файле, без вызова загрузчика или ldd.
bool readLibraries(Elf* elf, const QByteArray& data, ElfInfo& info) {
    for (int i = 1; i < info.sections; ++i) {
        auto* section = elf_getscn(elf, i);
        GElf_Shdr dyn{}, strings{};
        if (!section || !gelf_getshdr(section, &dyn)) return false;
        if (dyn.sh_type != SHT_DYNAMIC) continue;
        auto* linked = elf_getscn(elf, dyn.sh_link);
        if (!linked || !gelf_getshdr(linked, &strings) || strings.sh_type != SHT_STRTAB ||
            ((dyn.sh_flags | strings.sh_flags) & SHF_COMPRESSED) ||
            !fits(strings.sh_offset, strings.sh_size, data.size()) ||
            !fits(dyn.sh_offset, dyn.sh_size, data.size()) ||
            dyn.sh_entsize != gelf_fsize(elf, ELF_T_DYN, 1, EV_CURRENT) ||
            !dyn.sh_entsize || dyn.sh_size % dyn.sh_entsize || dyn.sh_size / dyn.sh_entsize > 65536)
            return false;
        auto* table = elf_getdata(section, nullptr);
        if (!table) return false;
        for (int j = 0; j < static_cast<int>(dyn.sh_size / dyn.sh_entsize); ++j) {
            GElf_Dyn item{};
            if (!gelf_getdyn(table, j, &item)) return false;
            if (item.d_tag == DT_NULL) break;
            if (item.d_tag != DT_NEEDED) continue;
            const auto offset = item.d_un.d_val;
            if (offset >= strings.sh_size || info.libraries.size() >= 256) return false;
            const char* name = data.constData() + strings.sh_offset + offset;
            const auto limit = std::min<quint64>(strings.sh_size - offset, 256);
            const auto len = strnlen(name, limit);
            if (len == limit) return false;
            QString value = QString::fromUtf8(name, len);
            for (auto& ch : value) if (!ch.isPrint()) ch = QChar('?');
            info.libraries.append(value);
        }
        // В обычном ELF одна таблица динамической компоновки.
        break;
    }
    return true;
}

void inspectElf(QByteArray& data, StaticResult& result) {
    if (!data.startsWith(QByteArray(ELFMAG, SELFMAG))) {
        result.elfStatus = "Сигнатуры ELF нет";
        return;
    }
    result.elfStatus = "ELF повреждён или имеет неподдерживаемую структуру";
    if (data.size() < EI_NIDENT || elf_version(EV_CURRENT) == EV_NONE) return;
    std::unique_ptr<Elf, decltype(&elf_end)> elf(elf_memory(data.data(), data.size()), elf_end);
    GElf_Ehdr header{};
    if (!elf || elf_kind(elf.get()) != ELF_K_ELF || !gelf_getehdr(elf.get(), &header) ||
        header.e_version != EV_CURRENT || header.e_ident[EI_VERSION] != EV_CURRENT ||
        header.e_ehsize != gelf_fsize(elf.get(), ELF_T_EHDR, 1, EV_CURRENT)) return;
    size_t sections = 0, segments = 0;
    if (elf_getshdrnum(elf.get(), &sections) || elf_getphdrnum(elf.get(), &segments) ||
        sections > 65536 || segments > 65536 ||
        (header.e_shnum && sections != header.e_shnum) ||
        (header.e_phnum != PN_XNUM && segments != header.e_phnum)) return;
    if ((sections && (!header.e_shoff ||
            header.e_shentsize != gelf_fsize(elf.get(), ELF_T_SHDR, 1, EV_CURRENT) ||
            !fits(header.e_shoff, sections * header.e_shentsize, data.size()))) ||
        (segments && (!header.e_phoff ||
            header.e_phentsize != gelf_fsize(elf.get(), ELF_T_PHDR, 1, EV_CURRENT) ||
            !fits(header.e_phoff, segments * header.e_phentsize, data.size())))) return;
    ElfInfo info;
    info.format = gelf_getclass(elf.get()) == ELFCLASS64 ? "ELF64" : "ELF32";
    info.byteOrder = header.e_ident[EI_DATA] == ELFDATA2LSB ? "Младший байт первым" : "Старший байт первым";
    info.machine = machine(header.e_machine);
    info.type = objectType(header.e_type);
    info.entry = "0x" + QString::number(header.e_entry, 16);
    info.sections = sections;
    info.segments = segments;
    if (!readLibraries(elf.get(), data, info)) return;
    result.elfStatus = info.format;
    result.elf = std::move(info);
}

struct YaraRuntime {
    int status = yr_initialize();
    ~YaraRuntime() { if (status == ERROR_SUCCESS) yr_finalize(); }
};

int onRule(YR_SCAN_CONTEXT*, int message, void* object, void* context) {
    if (message == CALLBACK_MSG_TOO_MANY_MATCHES) return CALLBACK_ERROR;
    if (message != CALLBACK_MSG_RULE_MATCHING) return CALLBACK_CONTINUE;
    const auto* rule = static_cast<YR_RULE*>(object);
    auto& result = *static_cast<StaticResult*>(context);
    QString description;
    YR_META* meta;
    yr_rule_metas_foreach(rule, meta) {
        if (meta->type == META_TYPE_STRING && std::strcmp(meta->identifier, "description") == 0)
            description = QString::fromUtf8(meta->string);
    }
    result.hits.push_back({QString::fromLatin1(rule->identifier), description});
    return CALLBACK_CONTINUE;
}

void scanRules(const QByteArray& data, StaticResult& result) {
    static const YaraRuntime runtime;
    result.scanError = "Не удалось загрузить локальные правила YARA.";
    YR_COMPILER* compilerPtr = nullptr;
    if (runtime.status != ERROR_SUCCESS || yr_compiler_create(&compilerPtr) != ERROR_SUCCESS) return;
    std::unique_ptr<YR_COMPILER, decltype(&yr_compiler_destroy)> compiler(compilerPtr, yr_compiler_destroy);
    if (yr_compiler_add_string(compiler.get(), localRules, nullptr) != 0) return;
    YR_RULES* rulesPtr = nullptr;
    if (yr_compiler_get_rules(compiler.get(), &rulesPtr) != ERROR_SUCCESS) return;
    std::unique_ptr<YR_RULES, decltype(&yr_rules_destroy)> rules(rulesPtr, yr_rules_destroy);
    YR_RULE* rule;
    yr_rules_foreach(rules.get(), rule) ++result.ruleCount;
    if (!result.ruleCount) return;
    const auto status = yr_rules_scan_mem(rules.get(), reinterpret_cast<const uint8_t*>(data.constData()),
                                          data.size(), SCAN_FLAGS_FAST_MODE, onRule, &result, 5);
    if (status == ERROR_SUCCESS) result.scanError.clear();
    else {
        result.hits.clear();
        result.scanError = status == ERROR_SCAN_TIMEOUT ? "Истекло время проверки YARA." :
                                                        "Проверка YARA прервана.";
    }
}
}

QString detectFormat(const QByteArray& data) {
    if (data.isEmpty()) return "Пустой файл";
    if (data.startsWith(QByteArray(ELFMAG, SELFMAG))) return "ELF";
    if (data.startsWith("#!")) {
        const auto first = QString::fromLatin1(data.left(256)).section('\n', 0, 0);
        static const QRegularExpression interpreter(R"((?:/|\s)(bash|sh|dash|zsh|perl|python[0-9.]*)(?:\s|$))");
        const auto program = interpreter.match(first).captured(1);
        auto type = program.isEmpty() ? QString("Скрипт") : QString("Скрипт ") + program;
        if (data.contains('\0')) type += " с двоичными данными";
        return type;
    }
    const auto mime = QMimeDatabase().mimeTypeForData(data.left(16384));
    if (mime.name() == "application/zip") return "Архив ZIP";
    if (mime.name() == "application/gzip") return "Архив gzip";
    if (mime.name() == "application/pdf") return "Документ PDF";
    if (mime.name() == "application/octet-stream") return "Двоичные данные";
    if (mime.name() == "text/plain") return "Текстовый файл";
    return mime.name();
}

StaticResult inspectBytes(const QString& filename, QByteArray data) {
    StaticResult result;
    result.filename = filename;
    for (auto& ch : result.filename) if (!ch.isPrint()) ch = QChar('?');
    result.format = detectFormat(data);
    result.size = data.size();
    result.sha256 = QString::fromLatin1(QCryptographicHash::hash(data, QCryptographicHash::Sha256).toHex());
    scanRules(data, result);
    inspectElf(data, result);
    return result;
}

StaticResult inspectFile(const std::filesystem::path& path, bool antivirus, const QString& databaseDir) {
    const auto data = readSnapshot(path, staticLimitMiB);
    auto result = inspectBytes(QString::fromStdString(path.filename().string()), data);
    if (antivirus) result.clam = scanWithClamAv(data, "/usr/bin/clamscan", 90000, databaseDir);
    return result;
}

QString StaticResult::text() const {
    QStringList lines{"LinuxSandbox · Статическая проверка без запуска", "Файл: " + filename,
                      QString("Размер: %1 байт").arg(size), "SHA-256: " + sha256,
                      "Тип: " + format, "Структура ELF: " + elfStatus};
    if (elf) {
        lines << "Архитектура: " + elf->machine << "Тип: " + elf->type
              << "Порядок байтов: " + elf->byteOrder << "Точка входа: " + elf->entry
              << QString("Секций: %1, сегментов: %2").arg(elf->sections).arg(elf->segments)
              << "Зависимости DT_NEEDED: " + (elf->libraries.isEmpty() ? QString("нет данных") :
                                                                      elf->libraries.join(", "));
    }
    if (scanError.isEmpty()) {
        lines << QString("YARA: совпало %1 из %2 правил").arg(hits.size()).arg(ruleCount);
        for (const auto& hit : hits) lines << hit.name + " — " + hit.description;
    } else lines << scanError;
    if (clam.status != "not_requested") lines << (clam.source == "folder" ? "Базы ClamAV из выбранной папки" : "Системные базы ClamAV");
    lines << "ClamAV: " + (clam.status == "not_requested" ? QString("проверка не запрошена") : clam.message);
    lines << "Совпадение с правилом не доказывает вредоносность. Отсутствие совпадений не гарантирует безопасность.";
    return lines.join('\n') + '\n';
}

QJsonObject StaticResult::json() const {
    QJsonObject root{{"file", filename}, {"size", size}, {"sha256", sha256},
                     {"format", format}, {"elfStatus", elfStatus}, {"elf", QJsonValue::Null}};
    if (elf) root["elf"] = QJsonObject{
        {"format", elf->format}, {"machine", elf->machine}, {"type", elf->type},
        {"byteOrder", elf->byteOrder}, {"entry", elf->entry}, {"sections", elf->sections},
        {"segments", elf->segments}, {"libraries", QJsonArray::fromStringList(elf->libraries)}};
    QJsonArray matches;
    root["clamav"] = clam.json();
    for (const auto& hit : hits)
        matches.append(QJsonObject{{"rule", hit.name}, {"description", hit.description}});
    root["yara"] = QJsonObject{{"completed", scanError.isEmpty()}, {"error", scanError},
                                {"ruleCount", ruleCount}, {"matches", matches}};
    return root;
}
