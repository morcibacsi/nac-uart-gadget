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

# --- helper addresses (call_usermodehelper per kernel build) ---
# Override with -DHELPER_17=0x... etc. if your unit differs.
set(HELPER_17 "0x40037f64u" CACHE STRING "Helper addr: 3.10.17-rt12 (Wave 2 / AIO Wave 1)")
set(HELPER_53 "0x8003e7c0u" CACHE STRING "Helper addr: 3.10.53-rt56 (Wave 3/4 / AIO Wave 2)")
set(HELPER_W1 "0x40037f64u" CACHE STRING "Helper addr: Wave 1 (3.10.17-rt12 mcount build)")

# --- firmware ---
add_executable(nac-uart-gadget main.c nac_builder.c)
target_include_directories(nac-uart-gadget PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(nac-uart-gadget pico_stdlib hardware_irq hardware_resets)
target_compile_definitions(nac-uart-gadget PRIVATE
    HELPER_17=${HELPER_17}
    HELPER_53=${HELPER_53}
    HELPER_W1=${HELPER_W1}
)

# UART debug output (USB port is the attack interface, not stdio)
pico_enable_stdio_usb(nac-uart-gadget 0)
pico_enable_stdio_uart(nac-uart-gadget 1)

pico_add_extra_outputs(nac-uart-gadget)
