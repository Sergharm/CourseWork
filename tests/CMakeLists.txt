add_executable(check_console check.cpp)
target_link_libraries(check_console PRIVATE PkgConfig::QT_CORE)
add_dependencies(check_console LinuxSandbox)
add_test(NAME menu_and_reports COMMAND check_console "$<TARGET_FILE:LinuxSandbox>")

add_executable(check_gui gui.cpp)
target_link_libraries(check_gui PRIVATE sandbox_ui)
add_test(NAME login_window COMMAND check_gui)
set_tests_properties(login_window PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen" TIMEOUT 15)

option(CHECK_ISOLATION "Запустить сетевые проверки в Bubblewrap" OFF)
if(CHECK_ISOLATION)
    add_executable(check_timeout timeout.cpp)
    target_link_libraries(check_timeout PRIVATE sandbox_core)
    target_include_directories(check_timeout PRIVATE "${CMAKE_BINARY_DIR}/$<CONFIG>")
    add_dependencies(check_timeout sandbox_core)
    add_test(NAME isolated_runs COMMAND check_console
        "$<TARGET_FILE:LinuxSandbox>" "$<TARGET_FILE:check_timeout>")
    set_tests_properties(isolated_runs PROPERTIES TIMEOUT 35 FIXTURES_SETUP verified_net)
    add_test(NAME events_window COMMAND check_gui --events)
    set_tests_properties(events_window PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
                         TIMEOUT 25 FIXTURES_REQUIRED verified_net)
endif()

add_executable(check_traces trace.cpp)
target_link_libraries(check_traces PRIVATE sandbox_core)
add_test(NAME trace_parser COMMAND check_traces "${CMAKE_CURRENT_SOURCE_DIR}/cases")

add_executable(check_static static.cpp)
target_link_libraries(check_static PRIVATE sandbox_core)
add_test(NAME static_analysis COMMAND check_static "$<TARGET_FILE:test_tcp>")

add_executable(check_activity activity.cpp)
target_link_libraries(check_activity PRIVATE sandbox_core)
add_test(NAME activity_parser COMMAND check_activity)

add_executable(check_import import.cpp)
target_link_libraries(check_import PRIVATE sandbox_core)
add_test(NAME trace_import COMMAND check_import)

add_executable(check_history history.cpp)
target_link_libraries(check_history PRIVATE sandbox_core)
add_test(NAME local_history COMMAND check_history)

add_executable(check_profiles profiles.cpp)
target_link_libraries(check_profiles PRIVATE sandbox_core)
add_test(NAME user_profiles COMMAND check_profiles)

add_executable(check_clamav clamav.cpp)
target_link_libraries(check_clamav PRIVATE sandbox_core)
add_test(NAME antivirus_responses COMMAND check_clamav)
find_program(CLAMSCAN_PROGRAM clamscan)
if(CLAMSCAN_PROGRAM)
    add_test(NAME antivirus_engine COMMAND check_clamav "${CLAMSCAN_PROGRAM}")
endif()
