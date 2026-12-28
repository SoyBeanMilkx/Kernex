include_guard(GLOBAL)

if(NOT DEFINED KERNEX_ROOT)
    get_filename_component(KERNEX_ROOT "${CMAKE_CURRENT_LIST_DIR}/.." ABSOLUTE)
endif()

if(NOT DEFINED KERNEX_BIN_DIR)
    if(EXISTS "${KERNEX_ROOT}/include/bin/libkernex.a")
        set(KERNEX_BIN_DIR "${KERNEX_ROOT}/include/bin")
    else()
        set(KERNEX_BIN_DIR "${KERNEX_ROOT}/build")
    endif()
endif()

if(NOT DEFINED KERNEX_KO_LDS)
    if(EXISTS "${KERNEX_ROOT}/tools/ko.lds")
        set(KERNEX_KO_LDS "${KERNEX_ROOT}/tools/ko.lds")
    else()
        set(KERNEX_KO_LDS "${KERNEX_ROOT}/src/sdk/ko.lds")
    endif()
endif()

if(NOT DEFINED KERNEX_NDK_BIN)
    if(DEFINED CMAKE_C_COMPILER AND NOT "${CMAKE_C_COMPILER}" STREQUAL "")
        get_filename_component(KERNEX_NDK_BIN "${CMAKE_C_COMPILER}" DIRECTORY)
    elseif(DEFINED ANDROID_NDK)
        file(GLOB _kx_ndk_bins "${ANDROID_NDK}/toolchains/llvm/prebuilt/*/bin")
        list(GET _kx_ndk_bins 0 KERNEX_NDK_BIN)
    endif()
endif()

set(KERNEX_KCC      "${KERNEX_NDK_BIN}/clang"        CACHE FILEPATH "")
set(KERNEX_KLD      "${KERNEX_NDK_BIN}/ld.lld"       CACHE FILEPATH "")
set(KERNEX_KOBJCOPY "${KERNEX_NDK_BIN}/llvm-objcopy" CACHE FILEPATH "")
set(KERNEX_KREADELF "${KERNEX_NDK_BIN}/llvm-readelf" CACHE FILEPATH "")
set(KERNEX_PYTHON3  "python3"                        CACHE STRING   "")

set(KERNEX_INCLUDE_DIR "${KERNEX_ROOT}/include")
set(KERNEX_KERNEL_LIB  "${KERNEX_BIN_DIR}/libkernex.a")
set(KERNEX_CORTEX_LIB  "${KERNEX_BIN_DIR}/libcortex.a")
set(KERNEX_CHECK_PY    "${KERNEX_ROOT}/tools/check.py")
set(KERNEX_PACK_PY     "${KERNEX_ROOT}/tools/pack.py")

set(KERNEX_KERNEL_CFLAGS
    --target=aarch64-linux-gnu -O2 -g -Wall -Wextra -Werror
    -DKX_FREESTANDING -I${KERNEX_INCLUDE_DIR}
    -fno-pic -fno-pie -ffreestanding -fno-builtin
    -ffixed-x18 -mgeneral-regs-only -mbranch-protection=bti -mcmodel=small
    -fno-stack-protector -fno-asynchronous-unwind-tables
    -fno-unwind-tables -fno-exceptions
)

function(kernex_add_ko target)
    cmake_parse_arguments(KX "NO_ALL" "OUTPUT" "SOURCES;INCLUDES;DEFINES" ${ARGN})
    if(NOT KX_SOURCES)
        message(FATAL_ERROR "kernex_add_ko(${target}): SOURCES is required")
    endif()
    if(NOT KX_OUTPUT)
        set(KX_OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/${target}.ko")
    endif()
    get_filename_component(_out_dir "${KX_OUTPUT}" DIRECTORY)

    set(_extra "")
    foreach(_inc IN LISTS KX_INCLUDES)
        list(APPEND _extra "-I${_inc}")
    endforeach()
    foreach(_def IN LISTS KX_DEFINES)
        list(APPEND _extra "-D${_def}")
    endforeach()

    set(_objs "")
    foreach(_src IN LISTS KX_SOURCES)
        get_filename_component(_abs "${_src}" ABSOLUTE)
        file(RELATIVE_PATH _rel "${CMAKE_CURRENT_SOURCE_DIR}" "${_abs}")
        if(_rel MATCHES "^\\.\\." OR IS_ABSOLUTE "${_rel}")
            string(MD5 _h "${_abs}")
            string(SUBSTRING "${_h}" 0 8 _h8)
            get_filename_component(_name "${_abs}" NAME)
            set(_rel "_ext_${_h8}_${_name}")
        endif()
        string(REPLACE "/" "__" _flat "${_rel}")
        string(REPLACE "\\" "__" _flat "${_flat}")
        string(REPLACE ":" "_" _flat "${_flat}")
        set(_obj "${CMAKE_CURRENT_BINARY_DIR}/${target}_objs/${_flat}.o")
        set(_dep_args "")
        set(_dep_opt "")
        if(CMAKE_VERSION VERSION_GREATER_EQUAL "3.20" OR CMAKE_GENERATOR MATCHES "Ninja")
            set(_dep "${_obj}.d")
            set(_dep_args -MMD -MF "${_dep}")
            set(_dep_opt DEPFILE "${_dep}")
        endif()
        add_custom_command(
            OUTPUT "${_obj}"
            COMMAND "${CMAKE_COMMAND}" -E make_directory "${CMAKE_CURRENT_BINARY_DIR}/${target}_objs"
            COMMAND "${KERNEX_KCC}" ${KERNEX_KERNEL_CFLAGS} ${_extra} ${_dep_args} -c "${_abs}" -o "${_obj}"
            DEPENDS "${_abs}" "${KERNEX_INCLUDE_DIR}/kernex.h"
            ${_dep_opt}
            VERBATIM
        )
        list(APPEND _objs "${_obj}")
    endforeach()

    add_custom_command(
        OUTPUT "${KX_OUTPUT}"
        COMMAND "${CMAKE_COMMAND}" -E make_directory "${_out_dir}"
        COMMAND "${KERNEX_KLD}" -r -T "${KERNEX_KO_LDS}"
                -u init_module -u cleanup_module -u __this_module
                -o "${KX_OUTPUT}" ${_objs} "${KERNEX_KERNEL_LIB}"
        COMMAND "${KERNEX_PYTHON3}" "${KERNEX_CHECK_PY}"
                --mode=ko --elf "${KX_OUTPUT}" --readelf "${KERNEX_KREADELF}"
        DEPENDS ${_objs} "${KERNEX_KERNEL_LIB}" "${KERNEX_KO_LDS}" "${KERNEX_CHECK_PY}"
        VERBATIM
    )

    if(KX_NO_ALL)
        add_custom_target(${target} DEPENDS "${KX_OUTPUT}")
    else()
        add_custom_target(${target} ALL DEPENDS "${KX_OUTPUT}")
    endif()
endfunction()

function(kernex_pack_ko ko_path out_blob)
    cmake_parse_arguments(KX "" "MOD_NAME" "" ${ARGN})
    set(_name_arg "")
    if(KX_MOD_NAME)
        set(_name_arg --name "${KX_MOD_NAME}")
    endif()
    add_custom_command(
        OUTPUT "${out_blob}"
        COMMAND "${KERNEX_PYTHON3}" "${KERNEX_PACK_PY}"
                --ko "${ko_path}" --objcopy "${KERNEX_KOBJCOPY}" --out "${out_blob}" ${_name_arg}
        DEPENDS "${ko_path}" "${KERNEX_PACK_PY}"
        VERBATIM
    )
endfunction()

function(kernex_add_module target)
    cmake_parse_arguments(KX "" "MOD_NAME" "SOURCES;USER;INCLUDES;USER_INCLUDES" ${ARGN})
    if(NOT KX_SOURCES)
        message(FATAL_ERROR "kernex_add_module(${target}): SOURCES is required")
    endif()

    set(_ko   "${CMAKE_CURRENT_BINARY_DIR}/${target}.ko")
    set(_blob "${CMAKE_CURRENT_BINARY_DIR}/${target}_blob.c")

    kernex_add_ko(${target}_ko SOURCES ${KX_SOURCES} INCLUDES ${KX_INCLUDES} OUTPUT "${_ko}")

    if(KX_MOD_NAME)
        kernex_pack_ko("${_ko}" "${_blob}" MOD_NAME "${KX_MOD_NAME}")
    else()
        kernex_pack_ko("${_ko}" "${_blob}")
    endif()

    add_executable(${target} ${KX_USER} "${_blob}")
    target_include_directories(${target} PRIVATE "${KERNEX_INCLUDE_DIR}" ${KX_USER_INCLUDES})
    target_link_libraries(${target} PRIVATE "${KERNEX_CORTEX_LIB}" z)
endfunction()
