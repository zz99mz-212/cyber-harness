cmake_minimum_required(VERSION 3.20)
project(cyberui LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

add_compile_options(-Wall -Wextra -Werror)

find_package(X11 REQUIRED)

# Optional platform accessibility bridge inputs. Detection only records what
# the build has; the bridge itself is staged and reports typed NODATA.
find_package(PkgConfig QUIET)
if(PkgConfig_FOUND)
  pkg_check_modules(ATSPI2 QUIET atspi-2)
  pkg_check_modules(DBUS1 QUIET dbus-1)
endif()
if(ATSPI2_FOUND)
  set(CYBERUI_HAVE_ATSPI 1)
else()
  set(CYBERUI_HAVE_ATSPI 0)
endif()
if(DBUS1_FOUND)
  set(CYBERUI_HAVE_DBUS 1)
else()
  set(CYBERUI_HAVE_DBUS 0)
endif()
message(STATUS "cyberui: atspi-2 headers=${CYBERUI_HAVE_ATSPI} dbus-1 headers=${CYBERUI_HAVE_DBUS}")

file(GLOB_RECURSE CYBERUI_SOURCES CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/src/*.cpp)
add_library(cyberui STATIC ${CYBERUI_SOURCES})
target_include_directories(cyberui PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(cyberui PUBLIC X11::X11)
# PUBLIC so tests compile the same honesty branch as the library.
target_compile_definitions(cyberui PUBLIC
  CYBERUI_HAVE_ATSPI=${CYBERUI_HAVE_ATSPI}
  CYBERUI_HAVE_DBUS=${CYBERUI_HAVE_DBUS})
if(ATSPI2_FOUND)
  target_include_directories(cyberui PRIVATE ${ATSPI2_INCLUDE_DIRS})
endif()
if(DBUS1_FOUND)
  target_include_directories(cyberui PRIVATE ${DBUS1_INCLUDE_DIRS})
endif()

add_executable(cyberui_demo demo/main.cpp)
target_link_libraries(cyberui_demo PRIVATE cyberui)

enable_testing()
# The platform-AX entry points must be real global symbols a host can bind.
add_test(NAME abi_exports
  COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_abi_exports.sh $<TARGET_FILE:cyberui>)
# Tests anchor read-only fixtures (gui/avalonia/...) at the repo root instead of
# the process CWD, so ctest and direct runs agree.
get_filename_component(CYBERUI_REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
file(GLOB TEST_SOURCES CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_*.cpp)
foreach(src ${TEST_SOURCES})
  get_filename_component(name ${src} NAME_WE)
  add_executable(${name} ${src})
  target_include_directories(${name} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
  target_compile_definitions(${name} PRIVATE
    "CYBERUI_REPO_ROOT=\"${CYBERUI_REPO_ROOT}\"")
  target_link_libraries(${name} PRIVATE cyberui)
  add_test(NAME ${name} COMMAND ${name})
endforeach()

# Live X11 event-seam test: compiles the loop TU with the native poll enabled.
if(X11_FOUND)
  add_executable(x11_seam tests/seam/x11_seam.cpp src/x11_wayland_loop.cpp)
  target_compile_definitions(x11_seam PRIVATE CYBERUI_X11_EVENT_BACKEND)
  target_link_libraries(x11_seam PRIVATE cyberui)
  add_test(NAME x11_seam COMMAND x11_seam)
endif()
