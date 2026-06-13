cmake_minimum_required(VERSION 3.15)
project(cheatdetect CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(MSVC)
  add_compile_options(/O2 /W3 /EHsc)
endif()

add_executable(cheatdetect
  src/main.cpp
  src/util.cpp
  src/pe.cpp
  src/scanner.cpp
  src/overlay.cpp
  src/handles.cpp
  src/memscan.cpp
)
target_include_directories(cheatdetect PRIVATE include)
target_link_libraries(cheatdetect PRIVATE user32 bcrypt)
