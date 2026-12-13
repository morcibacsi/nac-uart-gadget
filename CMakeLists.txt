# == DO NOT EDIT THE FOLLOWING LINES for the Raspberry Pi Pico VS Code Extension to work ==
if(WIN32)
    set(USERHOME $ENV{USERPROFILE})
else()
    set(USERHOME $ENV{HOME})
endif()
set(sdkVersion 2.3.1)
set(toolchainVersion 15_2_Rel1)
set(picotoolVersion 2.3.1)
set(picoVscode ${USERHOME}/.pico-sdk/cmake/pico-vscode.cmake)
if (EXISTS ${picoVscode})
    include(${picoVscode})
endif()
# ====================================================================================
cmake_minimum_required(VERSION 3.13)

set(PICO_BOARD pico CACHE STRING "Target board (pico, pico_w, pico2, ...)")

include(pico_sdk_import.cmake)

project(nac-uart-gadget C CXX ASM)
set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)
pico_sdk_init()

# --- payload selection ---
# Pass -DPAYLOAD=sed (or cfg, both, reboot, telnet, splash) to pick a
# payload from payloads/.  Pass -DPAYLOAD_FILE=/abs/path for a custom blob.
set(PAYLOAD "sed" CACHE STRING "Payload name from payloads/ (or set PAYLOAD_FILE)")
set(PAYLOAD_FILE "" CACHE FILEPATH "Override: absolute path to a blob file")

if (PAYLOAD_FILE)
    set(_BLOB "${PAYLOAD_FILE}")
else ()
    set(_BLOB "${CMAKE_CURRENT_SOURCE_DIR}/payloads/${PAYLOAD}")
endif ()

message(STATUS "Using payload: ${PAYLOAD}")

if (NOT EXISTS "${_BLOB}")
    message(FATAL_ERROR "Payload blob not found: ${_BLOB}\n"
            "  Available: reboot, sed, cfg, both, telnet, splash\n"
            "  cmake -DPAYLOAD=sed ..")
endif ()

set(PAYLOAD_HEADER "${CMAKE_CURRENT_BINARY_DIR}/payload.h")

find_package(Python3 COMPONENTS Interpreter REQUIRED)
add_custom_command(
        OUTPUT  "${PAYLOAD_HEADER}"
        COMMAND ${Python3_EXECUTABLE}
                "${CMAKE_CURRENT_SOURCE_DIR}/convert_payload.py"
                "${_BLOB}" "${PAYLOAD_HEADER}"
        DEPENDS "${_BLOB}" "${CMAKE_CURRENT_SOURCE_DIR}/convert_payload.py"
        COMMENT "Converting payload '${PAYLOAD}' -> payload.h"
)

# --- firmware ---
add_executable(nac-uart-gadget main.c "${PAYLOAD_HEADER}")
target_include_directories(nac-uart-gadget PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
target_link_libraries(nac-uart-gadget pico_stdlib hardware_irq hardware_resets)

# UART debug output (USB port is the attack interface, not stdio)
pico_enable_stdio_usb(nac-uart-gadget 0)
pico_enable_stdio_uart(nac-uart-gadget 1)

pico_add_extra_outputs(nac-uart-gadget)
