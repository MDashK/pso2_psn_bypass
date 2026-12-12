cmake_minimum_required(VERSION 3.0)

project(pso2_psn_bypass)

if(NOT DEFINED CMAKE_TOOLCHAIN_FILE)
  if(DEFINED ENV{VITASDK})
    set(CMAKE_TOOLCHAIN_FILE "$ENV{VITASDK}/share/vita.toolchain.cmake" CACHE PATH "toolchain file")
  else()
    message(FATAL_ERROR "Por favor define VITASDK no environment")
  endif()
endif()

include("${VITASDK}/share/vita.cmake" REQUIRED)

set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -std=gnu11 -Wl,-q -Wall -O2 -fno-builtin")

add_executable(pso2_psn_bypass
  pso2_psn_bypass.c
)

set_target_properties(pso2_psn_bypass PROPERTIES
  LINK_FLAGS "-nostdlib"
)

target_link_libraries(pso2_psn_bypass
  taihen_stub
  SceLibKernel_stub
  SceKernelThreadMgr_stub
  SceKernelModulemgr_stub
  gcc
)

add_custom_command(OUTPUT pso2_psn_bypass.velf
  COMMAND /usr/local/vitasdk/bin/vita-elf-create
          -m module_start,module_stop,module_stop
          pso2_psn_bypass
          pso2_psn_bypass.velf
  DEPENDS pso2_psn_bypass
)

add_custom_command(OUTPUT pso2_psn_bypass.suprx
  COMMAND /usr/local/vitasdk/bin/vita-make-fself
          -c pso2_psn_bypass.velf
          pso2_psn_bypass.suprx
  DEPENDS pso2_psn_bypass.velf
)

add_custom_target(suprx ALL DEPENDS pso2_psn_bypass.suprx)
