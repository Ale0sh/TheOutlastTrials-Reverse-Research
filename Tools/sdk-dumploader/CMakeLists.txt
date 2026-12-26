cmake_minimum_required(VERSION 3.15)

project(sdk-dumploader LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

file(GLOB LOADER_SOURCES CONFIGURE_DEPENDS
    "${CMAKE_SOURCE_DIR}/src/*.cpp"
)

add_executable(sdk-dumploader ${LOADER_SOURCES})

target_include_directories(sdk-dumploader PRIVATE
    "${CMAKE_SOURCE_DIR}/include"
)

target_compile_options(sdk-dumploader PRIVATE
    /W4 /permissive- /utf-8 /EHsc
)

target_link_options(sdk-dumploader PRIVATE
    /SUBSYSTEM:CONSOLE
)

target_link_libraries(sdk-dumploader PRIVATE
    kernel32 user32 advapi32 shell32
)

set_target_properties(sdk-dumploader PROPERTIES
    OUTPUT_NAME "sdk-dumploader"
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_SOURCE_DIR}/out"
    RUNTIME_OUTPUT_DIRECTORY_RELEASE "${CMAKE_SOURCE_DIR}/out"
)