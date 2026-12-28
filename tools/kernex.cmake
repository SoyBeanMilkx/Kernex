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
set(KERNEX_KCFI_PY     "${KERNEX_ROOT}/tools/kcfi.py")
set(KERNEX_PACK_PY     "${KERNEX_ROOT}/tools/pack.py")

set(KERNEX_KERNEL_CFLAGS
    --target=aarch64-linux-gnu -O2 -g -Wall -Wextra -Werror
    -DKX_FREESTANDING -I${KERNEX_INCLUDE_DIR}
    -fno-pic -fno-pie -ffreestanding -fno-builtin
    -ffixed-x18 -mgeneral-regs-only -mbranch-protection=bti -mcmodel=small
    -fno-stack-protector -fno-asynchronous-unwind-tables
    -fno-unwind-tables -fno-exceptions
)

set(KERNEX_KERNEL_ASFLAGS
    --target=aarch64-linux-gnu -g -Wall -Wextra -Werror
    -DKX_FREESTANDING -I${KERNEX_INCLUDE_DIR}
)

set(KERNEX_KERNEL_RAW_ASFLAGS
    --target=aarch64-linux-gnu -g -Wall -Wextra -Werror
    -I${KERNEX_INCLUDE_DIR}
)

function(_kernex_obj_path out_var target abs_src)
    file(RELATIVE_PATH _rel "${CMAKE_CURRENT_SOURCE_DIR}" "${abs_src}")
    if(_rel MATCHES "^\\.\\." OR IS_ABSOLUTE "${_rel}")
        string(MD5 _h "${abs_src}")
        string(SUBSTRING "${_h}" 0 8 _h8)
        get_filename_component(_name "${abs_src}" NAME)
        set(_rel "_ext_${_h8}_${_name}")
    endif()
    string(REPLACE "/" "__" _flat "${_rel}")
    string(REPLACE "\\" "__" _flat "${_flat}")
    string(REPLACE ":" "_" _flat "${_flat}")
    set(${out_var} "${CMAKE_CURRENT_BINARY_DIR}/${target}_objs/${_flat}.o" PARENT_SCOPE)
endfunction()

function(kernex_add_ko target)
    cmake_parse_arguments(KX "NO_ALL" "OUTPUT" "SOURCES;KCFI_SOURCES;INCLUDES;DEFINES;CFLAGS" ${ARGN})
    if(NOT KX_SOURCES AND NOT KX_KCFI_SOURCES)
        message(FATAL_ERROR "kernex_add_ko(${target}): SOURCES or KCFI_SOURCES is required")
    endif()
    if(NOT KX_OUTPUT)
        set(KX_OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/${target}.ko")
    endif()
    get_filename_component(_out_dir "${KX_OUTPUT}" DIRECTORY)

    set(_inc_flags "")
    foreach(_inc IN LISTS KX_INCLUDES)
        get_filename_component(_abs_inc "${_inc}" ABSOLUTE)
        list(APPEND _inc_flags "-I${_abs_inc}")
    endforeach()
    set(_def_flags "")
    foreach(_def IN LISTS KX_DEFINES)
        list(APPEND _def_flags "-D${_def}")
    endforeach()

    set(_use_depfile FALSE)
    if(CMAKE_VERSION VERSION_GREATER_EQUAL "3.20" OR CMAKE_GENERATOR MATCHES "Ninja")
        set(_use_depfile TRUE)
    endif()

    set(_objs "")
    set(_seen_srcs "")
    foreach(_src IN LISTS KX_SOURCES)
        get_filename_component(_abs "${_src}" ABSOLUTE)
        list(APPEND _seen_srcs "${_abs}")
        _kernex_obj_path(_obj "${target}" "${_abs}")
        get_filename_component(_ext "${_abs}" LAST_EXT)

        set(_dep_args "")
        set(_dep_opt "")
        if(_ext STREQUAL ".s")
            set(_cmd_flags ${KERNEX_KERNEL_RAW_ASFLAGS} ${_inc_flags})
            set(_src_deps "${_abs}")
        elseif(_ext STREQUAL ".S")
            if(_use_depfile)
                set(_dep "${_obj}.d")
                set(_dep_args -MMD -MF "${_dep}")
                set(_dep_opt DEPFILE "${_dep}")
            endif()
            set(_cmd_flags ${KERNEX_KERNEL_ASFLAGS} ${_inc_flags} ${_def_flags})
            set(_src_deps "${_abs}" "${KERNEX_INCLUDE_DIR}/kernex.h")
        else()
            if(_use_depfile)
                set(_dep "${_obj}.d")
                set(_dep_args -MMD -MF "${_dep}")
                set(_dep_opt DEPFILE "${_dep}")
            endif()
            set(_cmd_flags ${KERNEX_KERNEL_CFLAGS} ${KX_CFLAGS} ${_inc_flags} ${_def_flags})
            set(_src_deps "${_abs}" "${KERNEX_INCLUDE_DIR}/kernex.h")
        endif()

        add_custom_command(
            OUTPUT "${_obj}"
            COMMAND "${CMAKE_COMMAND}" -E make_directory "${CMAKE_CURRENT_BINARY_DIR}/${target}_objs"
            COMMAND "${KERNEX_KCC}" ${_cmd_flags} ${_dep_args} -c "${_abs}" -o "${_obj}"
            DEPENDS ${_src_deps}
            ${_dep_opt}
            VERBATIM
        )
        list(APPEND _objs "${_obj}")
    endforeach()

    set(_kcfi_srcs "")
    set(_kcfi_objs "")
    set(_kcfi_pairs "")
    foreach(_src IN LISTS KX_KCFI_SOURCES)
        get_filename_component(_abs "${_src}" ABSOLUTE)
        get_filename_component(_ext "${_abs}" LAST_EXT)
        if(_ext STREQUAL ".S" OR _ext STREQUAL ".s")
            message(FATAL_ERROR "kernex_add_ko(${target}): assembly file '${_src}' must be in SOURCES, not KCFI_SOURCES")
        endif()
        list(FIND _seen_srcs "${_abs}" _dup_idx)
        if(NOT _dup_idx EQUAL -1)
            message(FATAL_ERROR "kernex_add_ko(${target}): '${_src}' listed in both SOURCES and KCFI_SOURCES")
        endif()
        list(APPEND _seen_srcs "${_abs}")

        _kernex_obj_path(_obj "${target}" "${_abs}")
        set(_dep_args "")
        set(_dep_opt "")
        if(_use_depfile)
            set(_dep "${_obj}.d")
            set(_dep_args -MMD -MF "${_dep}")
            set(_dep_opt DEPFILE "${_dep}")
        endif()

        add_custom_command(
            OUTPUT "${_obj}"
            COMMAND "${CMAKE_COMMAND}" -E make_directory "${CMAKE_CURRENT_BINARY_DIR}/${target}_objs"
            COMMAND "${KERNEX_KCC}" ${KERNEX_KERNEL_CFLAGS} ${KX_CFLAGS} -fsanitize=kcfi ${_inc_flags} ${_def_flags}
                    ${_dep_args} -c "${_abs}" -o "${_obj}"
            DEPENDS "${_abs}" "${KERNEX_INCLUDE_DIR}/kernex.h"
            ${_dep_opt}
            VERBATIM
        )
        list(APPEND _objs "${_obj}")
        list(APPEND _kcfi_srcs "${_abs}")
        list(APPEND _kcfi_objs "${_obj}")
        list(APPEND _kcfi_pairs --pair "${_abs}" "${_obj}")
    endforeach()

    if(_kcfi_objs)
        set(_kcfi_alt_obj "${CMAKE_CURRENT_BINARY_DIR}/${target}_objs/__kx_kcfi_alt.o")
        add_custom_command(
            OUTPUT "${_kcfi_alt_obj}"
            COMMAND "${CMAKE_COMMAND}" -E make_directory "${CMAKE_CURRENT_BINARY_DIR}/${target}_objs"
            COMMAND "${KERNEX_PYTHON3}" "${KERNEX_KCFI_PY}"
                    --cc "${KERNEX_KCC}" --out "${_kcfi_alt_obj}" ${_kcfi_pairs}
                    -- ${KERNEX_KERNEL_CFLAGS} ${KX_CFLAGS} ${_inc_flags} ${_def_flags}
            DEPENDS ${_kcfi_srcs} ${_kcfi_objs} "${KERNEX_KCFI_PY}"
            VERBATIM
        )
        list(APPEND _objs "${_kcfi_alt_obj}")
    endif()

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
    cmake_parse_arguments(KX "" "MOD_NAME" "SOURCES;KCFI_SOURCES;USER;INCLUDES;DEFINES;CFLAGS;USER_INCLUDES" ${ARGN})
    if(NOT KX_SOURCES AND NOT KX_KCFI_SOURCES)
        message(FATAL_ERROR "kernex_add_module(${target}): SOURCES or KCFI_SOURCES is required")
    endif()

    set(_ko   "${CMAKE_CURRENT_BINARY_DIR}/${target}.ko")
    set(_blob "${CMAKE_CURRENT_BINARY_DIR}/${target}_blob.c")

    set(_ko_args OUTPUT "${_ko}")
    if(KX_SOURCES)
        list(APPEND _ko_args SOURCES ${KX_SOURCES})
    endif()
    if(KX_KCFI_SOURCES)
        list(APPEND _ko_args KCFI_SOURCES ${KX_KCFI_SOURCES})
    endif()
    if(KX_INCLUDES)
        list(APPEND _ko_args INCLUDES ${KX_INCLUDES})
    endif()
    if(KX_DEFINES)
        list(APPEND _ko_args DEFINES ${KX_DEFINES})
    endif()
    if(KX_CFLAGS)
        list(APPEND _ko_args CFLAGS ${KX_CFLAGS})
    endif()
    kernex_add_ko(${target}_ko ${_ko_args})

    if(KX_MOD_NAME)
        kernex_pack_ko("${_ko}" "${_blob}" MOD_NAME "${KX_MOD_NAME}")
    else()
        kernex_pack_ko("${_ko}" "${_blob}")
    endif()

    add_executable(${target} ${KX_USER} "${_blob}")
    target_include_directories(${target} PRIVATE "${KERNEX_INCLUDE_DIR}" ${KX_USER_INCLUDES})
    target_link_libraries(${target} PRIVATE "${KERNEX_CORTEX_LIB}" z)
endfunction()
