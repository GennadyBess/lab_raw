cmake_minimum_required(VERSION 3.16)
project(raw_ethernet_exchange LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

find_package(Threads REQUIRED)

set(CORE_SOURCES
    src/config.cpp
    src/protocol.cpp
    src/telemetry.cpp
)

if(UNIX AND NOT APPLE)
    add_executable(raw_node
        src/main.cpp
        src/raw_socket.cpp
        src/exchange_loop.cpp
        ${CORE_SOURCES}
    )
    target_include_directories(raw_node PRIVATE ${CMAKE_SOURCE_DIR}/include)
    target_compile_definitions(raw_node PRIVATE _GNU_SOURCE)
    target_compile_options(raw_node PRIVATE
        -O3 -g -fno-omit-frame-pointer -march=native -mtune=native -flto -DNDEBUG
        -fno-plt -fno-semantic-interposition
        -Wall -Wextra -Wpedantic
    )
    target_link_options(raw_node PRIVATE -flto -g)
    target_link_libraries(raw_node PRIVATE Threads::Threads)
endif()

enable_testing()
add_executable(test_core
    tests/test_core.cpp
    ${CORE_SOURCES}
)
target_include_directories(test_core PRIVATE ${CMAKE_SOURCE_DIR}/include)
target_compile_options(test_core PRIVATE -O2 -UNDEBUG -Wall -Wextra -Wpedantic)
target_link_libraries(test_core PRIVATE Threads::Threads)
add_test(NAME core_tests COMMAND test_core)
set_tests_properties(core_tests PROPERTIES WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
