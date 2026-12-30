cmake_minimum_required(VERSION 3.20)
project(boveda_backend LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(PkgConfig REQUIRED)
pkg_check_modules(PQXX REQUIRED IMPORTED_TARGET libpqxx)
find_package(OpenSSL REQUIRED)
find_package(CURL REQUIRED)

add_executable(boveda_server
    src/main.cpp
    src/crypto.cpp
    src/mailer.cpp
    src/core/helpers.cpp
    src/routes/custody_routes.cpp
    src/routes/business_days_routes.cpp
    src/routes/export_routes.cpp
)

target_include_directories(boveda_server PRIVATE
    src
    third_party/Crow/include
)

target_link_libraries(boveda_server PRIVATE
    PkgConfig::PQXX
    OpenSSL::Crypto
    CURL::libcurl
    pthread
)