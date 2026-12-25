file(WRITE "${OUTPUT}.tmp" "#pragma once\n#include <cstddef>\nnamespace allowed {\n")
set(rows "")
foreach(name IN LISTS NAMES)
    set(path "${file_${name}}")
    file(SIZE "${path}" size)
    if(size GREATER 2097152 OR size EQUAL 0)
        message(FATAL_ERROR "Допустимый размер учебного примера — от 1 байта до 2 МиБ: ${path}")
    endif()
    file(READ "${path}" bytes HEX)
    string(REGEX REPLACE "(..)" "0x\\1, " bytes "${bytes}")
    string(REGEX REPLACE "([^ ]+ [^ ]+ [^ ]+ [^ ]+ [^ ]+ [^ ]+ [^ ]+ [^ ]+ )" "\\1\n" bytes "${bytes}")
    file(APPEND "${OUTPUT}.tmp" "inline constexpr unsigned char sample_${name}[] = {\n${bytes}\n};\n")
    string(REPLACE "\\" "\\\\" label "${title_${name}}")
    string(REPLACE "\"" "\\\"" label "${label}")
    string(APPEND rows "    {\"test_${name}\", \"${label}\", sample_${name}, sizeof sample_${name}},\n")
endforeach()
file(APPEND "${OUTPUT}.tmp" "
struct Example {
    const char* file;
    const char* title;
    const unsigned char* bytes;
    std::size_t size;
};
inline constexpr Example examples[] = {
${rows}};
}
")
file(RENAME "${OUTPUT}.tmp" "${OUTPUT}")
