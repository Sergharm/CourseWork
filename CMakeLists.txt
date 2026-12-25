cmake_minimum_required(VERSION 3.16)
project(LinuxSandbox VERSION 1.3.1 LANGUAGES CXX)
add_compile_definitions(SANDBOX_VERSION="${PROJECT_VERSION}")

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
    message(FATAL_ERROR "LinuxSandbox requires Linux")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/$<CONFIG>")

# Один список определяет цели сборки, меню и состав поставки.
function(add_sample name title)
    if(NOT name MATCHES "^[a-z][a-z0-9_]*$" OR NOT title OR title MATCHES "[;$]")
        message(FATAL_ERROR "Проверьте имя и подпись образца: ${name}")
    endif()
    add_executable(test_${name} samples/${name}.cpp)
    target_include_directories(test_${name} PRIVATE include)
    list(APPEND sample_names "${name}")
    list(APPEND sample_targets "test_${name}")
    list(APPEND sample_args "-Dfile_${name}=$<TARGET_FILE:test_${name}>" "-Dtitle_${name}=${title}")
    set(sample_names "${sample_names}" PARENT_SCOPE)
    set(sample_targets "${sample_targets}" PARENT_SCOPE)
    set(sample_args "${sample_args}" PARENT_SCOPE)
endfunction()
include(samples/list.cmake)

# Содержимое бинарников фиксируется при сборке и проверяется перед запуском.
set(allowed_tests "${CMAKE_CURRENT_BINARY_DIR}/$<CONFIG>/AllowedTests.h")
add_custom_command(
    OUTPUT "${allowed_tests}"
    COMMAND "${CMAKE_COMMAND}" "-DNAMES=${sample_names}" ${sample_args}
        "-DOUTPUT=${allowed_tests}" -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/EmbedTests.cmake"
    DEPENDS ${sample_targets} samples/list.cmake cmake/EmbedTests.cmake
    VERBATIM
)

find_package(PkgConfig REQUIRED)
pkg_check_modules(QT_CORE REQUIRED IMPORTED_TARGET Qt6Core)
pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium>=1.0.18)

find_path(ELF_INCLUDE_DIR gelf.h)
find_library(ELF_LIBRARY elf)
find_path(YARA_INCLUDE_DIR yara.h)
find_library(YARA_LIBRARY yara)
if(NOT ELF_INCLUDE_DIR OR NOT ELF_LIBRARY OR NOT YARA_INCLUDE_DIR OR NOT YARA_LIBRARY)
    message(FATAL_ERROR "Install libelf-dev and libyara-dev (YARA 4.x)")
endif()
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS rules/local.yar)
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/rules/local.yar" RULE_SOURCE)
configure_file(cmake/LocalRules.h.in LocalRules.h @ONLY)

add_library(sandbox_core STATIC
    src/Account.cpp
    src/Activity.cpp
    src/TraceImport.cpp
    src/ClamAv.cpp
    src/History.cpp
    src/RunReport.cpp
    src/IsolationManager.cpp
    src/NetworkMonitor.cpp
    src/ProcessManager.cpp
    src/ReportManager.cpp
    src/Sandbox.cpp
    src/StaticAnalysis.cpp
    "${allowed_tests}"
)
target_include_directories(sandbox_core PUBLIC include PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/$<CONFIG>")
target_link_libraries(sandbox_core PUBLIC PkgConfig::QT_CORE PRIVATE PkgConfig::SODIUM)
target_include_directories(sandbox_core SYSTEM PRIVATE "${ELF_INCLUDE_DIR}" "${YARA_INCLUDE_DIR}" "${CMAKE_CURRENT_BINARY_DIR}")
target_link_libraries(sandbox_core PRIVATE "${ELF_LIBRARY}" "${YARA_LIBRARY}")

pkg_check_modules(QT_WIDGETS REQUIRED IMPORTED_TARGET Qt6Widgets)
find_package(Threads REQUIRED)
add_library(sandbox_ui STATIC src/Login.cpp src/Window.cpp src/Overview.cpp src/Archive.cpp)
target_link_libraries(sandbox_ui PUBLIC sandbox_core PkgConfig::QT_WIDGETS PRIVATE Threads::Threads)

add_executable(LinuxSandbox src/main.cpp src/ConsoleUI.cpp)
target_link_libraries(LinuxSandbox PRIVATE sandbox_ui)
install(TARGETS LinuxSandbox ${sample_targets} RUNTIME DESTINATION .)
install(FILES tests/cases/example.txt DESTINATION .)
foreach(target sandbox_core sandbox_ui LinuxSandbox ${sample_targets})
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
endforeach()

include(CTest)
if(BUILD_TESTING)
    add_subdirectory(tests)
endif()
