cmake_minimum_required(VERSION 3.18)
project(kernex LANGUAGES NONE)

set(ANDROID_API "29" CACHE STRING "Android API level")
set(NDK_BIN "" CACHE PATH "Android NDK LLVM bin directory")

if(NOT NDK_BIN)
    set(_ndk_candidates "")
    if(DEFINED ENV{ANDROID_NDK_HOME})
        list(APPEND _ndk_candidates "$ENV{ANDROID_NDK_HOME}")
    endif()
    if(DEFINED ENV{ANDROID_NDK_ROOT})
        list(APPEND _ndk_candidates "$ENV{ANDROID_NDK_ROOT}")
    endif()
    file(GLOB _home_ndks "$ENV{HOME}/Library/Android/sdk/ndk/*" "$ENV{HOME}/Android/Sdk/ndk/*")
    list(SORT _home_ndks ORDER DESCENDING)
    list(APPEND _ndk_candidates ${_home_ndks})
    foreach(_ndk IN LISTS _ndk_candidates)
        file(GLOB _bins "${_ndk}/toolchains/llvm/prebuilt/*/bin")
        if(_bins)
            list(GET _bins 0 NDK_BIN)
            break()
        endif()
    endforeach()
endif()

if(NOT NDK_BIN OR NOT EXISTS "${NDK_BIN}/clang")
    message(FATAL_ERROR "Android NDK not found. Pass -DNDK_BIN=/path/to/ndk/.../bin")
endif()

find_package(Python3 REQUIRED COMPONENTS Interpreter)

set(KCC      "${NDK_BIN}/clang")
set(KLD      "${NDK_BIN}/ld.lld")
set(KAR      "${NDK_BIN}/llvm-ar")
set(KOBJCOPY "${NDK_BIN}/llvm-objcopy")
set(KREADELF "${NDK_BIN}/llvm-readelf")
set(KOBJDUMP "${NDK_BIN}/llvm-objdump")
set(UCC      "${NDK_BIN}/aarch64-linux-android${ANDROID_API}-clang")
set(PY       "${Python3_EXECUTABLE}")

set(S "${CMAKE_SOURCE_DIR}")
set(B "${CMAKE_BINARY_DIR}")

set(CORE_FLAGS
    --target=aarch64-linux-gnu -O2 -g -Wall -Wextra -Werror
    -DKX_FREESTANDING -I${S}/include -I${S}/src/core
    -fPIC -fno-plt -fvisibility=hidden
    -fno-semantic-interposition -fdirect-access-external-data
    -ffreestanding -fno-builtin -ffixed-x18 -mgeneral-regs-only
    -mbranch-protection=bti -fno-stack-protector
    -fno-asynchronous-unwind-tables -fno-unwind-tables
    -fno-jump-tables -fno-exceptions -nostdlib
)

set(SDK_FLAGS
    --target=aarch64-linux-gnu -O2 -g -Wall -Wextra -Werror
    -DKX_FREESTANDING -I${S}/include -I${S}/src/sdk
    -fno-pic -fno-pie -ffreestanding -fno-builtin
    -ffixed-x18 -mgeneral-regs-only -mbranch-protection=bti -mcmodel=small
    -fno-stack-protector -fno-asynchronous-unwind-tables
    -fno-unwind-tables -fno-exceptions
)

set(CORTEX_FLAGS -O2 -g -Wall -Wextra -Werror -I${S}/include -fPIC)

function(kx_compile out_var cc subdir)
    cmake_parse_arguments(A "" "" "FLAGS;DEPS;SRCS" ${ARGN})
    set(_objs "")
    foreach(_src IN LISTS A_SRCS)
        get_filename_component(_stem "${_src}" NAME_WE)
        get_filename_component(_ext  "${_src}" LAST_EXT)
        string(REPLACE "." "" _ext "${_ext}")
        set(_obj "${B}/obj/${subdir}/${_stem}_${_ext}.o")
        add_custom_command(
            OUTPUT "${_obj}"
            COMMAND "${CMAKE_COMMAND}" -E make_directory "${B}/obj/${subdir}"
            COMMAND "${cc}" ${A_FLAGS} -c "${S}/${_src}" -o "${_obj}"
            DEPENDS "${S}/${_src}" ${A_DEPS}
            VERBATIM
        )
        list(APPEND _objs "${_obj}")
    endforeach()
    set(${out_var} "${_objs}" PARENT_SCOPE)
endfunction()

kx_compile(CORE_OBJS "${KCC}" core
    FLAGS ${CORE_FLAGS}
    DEPS  ${S}/include/kernex.h ${S}/src/core/proto.h ${S}/src/core/core.h
          ${S}/src/core/base/base.h ${S}/src/core/ctrl/ctrl.h
          ${S}/src/core/hook/hook.h ${S}/src/core/hwbp/hwbp.h
    SRCS  src/core/base/btf.c src/core/base/kern.c src/core/base/ksym.c
          src/core/base/mmu.c src/core/base/util.c
          src/core/ctrl/client.c src/core/ctrl/entry.c src/core/ctrl/entry.S src/core/ctrl/rpc.c
          src/core/hook/chain.c src/core/hook/patch.c src/core/hook/reloc.c src/core/hook/tramp.S
          src/core/hwbp/regs.S src/core/hwbp/slot.c src/core/hwbp/step.c src/core/hwbp/trap.c
)

add_custom_command(
    OUTPUT "${B}/kx_hub.elf"
    COMMAND "${KLD}" -T "${S}/src/core/core.lds" --no-dynamic-linker -Bstatic --gc-sections
            -o "${B}/kx_hub.elf" ${CORE_OBJS}
    DEPENDS ${CORE_OBJS} "${S}/src/core/core.lds"
    VERBATIM
)

add_custom_command(
    OUTPUT "${B}/kx_hub.bin"
    COMMAND "${KOBJCOPY}" -O binary "${B}/kx_hub.elf" "${B}/kx_hub.bin"
    COMMAND "${PY}" "${S}/tools/check.py" --mode=hub --elf "${B}/kx_hub.elf" --bin "${B}/kx_hub.bin"
            --readelf "${KREADELF}" --objdump "${KOBJDUMP}"
    DEPENDS "${B}/kx_hub.elf" "${S}/tools/check.py"
    VERBATIM
)

kx_compile(SDK_PLAIN_OBJS "${KCC}" sdk
    FLAGS ${SDK_FLAGS}
    DEPS  ${S}/include/kernex.h ${S}/src/core/proto.h ${S}/src/sdk/sdk.h
    SRCS  src/sdk/boot.c src/sdk/call.c src/sdk/cfi.S src/sdk/stub.c
)

add_custom_command(
    OUTPUT "${B}/obj/sdk/cfi_c.o"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${B}/obj/sdk"
    COMMAND "${KCC}" ${SDK_FLAGS} -fsanitize=kcfi -c "${S}/src/sdk/cfi.c" -o "${B}/obj/sdk/cfi_c.o"
    COMMAND "${PY}" "${S}/tools/check.py" --mode=cfi --elf "${B}/obj/sdk/cfi_c.o" --objdump "${KOBJDUMP}"
    DEPENDS "${S}/src/sdk/cfi.c" "${S}/include/kernex.h" "${S}/src/core/proto.h" "${S}/src/sdk/sdk.h" "${S}/tools/check.py"
    VERBATIM
)

add_custom_command(
    OUTPUT "${B}/obj/sdk/hub_S.o"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${B}/obj/sdk"
    COMMAND "${KCC}" ${SDK_FLAGS} -I${B} -c "${S}/src/sdk/hub.S" -o "${B}/obj/sdk/hub_S.o"
    DEPENDS "${S}/src/sdk/hub.S" "${B}/kx_hub.bin"
    VERBATIM
)

set(SDK_OBJS ${SDK_PLAIN_OBJS} "${B}/obj/sdk/cfi_c.o" "${B}/obj/sdk/hub_S.o")

add_custom_command(
    OUTPUT "${B}/libkernex.a"
    COMMAND "${CMAKE_COMMAND}" -E rm -f "${B}/libkernex.a"
    COMMAND "${KAR}" rcs "${B}/libkernex.a" ${SDK_OBJS}
    DEPENDS ${SDK_OBJS}
    VERBATIM
)

kx_compile(CORTEX_OBJS "${UCC}" user
    FLAGS ${CORTEX_FLAGS}
    DEPS  ${S}/include/kernex.h ${S}/src/core/proto.h ${S}/src/user/user.h
    SRCS  src/user/donor.c src/user/gzip.c src/user/ksym.c
          src/user/load.c src/user/patch.c src/user/run.c src/user/stat.c
)

add_custom_command(
    OUTPUT "${B}/libcortex.a"
    COMMAND "${CMAKE_COMMAND}" -E rm -f "${B}/libcortex.a"
    COMMAND "${KAR}" rcs "${B}/libcortex.a" ${CORTEX_OBJS}
    DEPENDS ${CORTEX_OBJS}
    VERBATIM
)

set(DEMO_BINS "")
function(kx_add_demo name)
    set(_src  "${S}/demo/${name}/main.c")
    set(_obj  "${B}/obj/demo/${name}.o")
    set(_ko   "${B}/demo/${name}.ko")
    set(_blob "${B}/demo/${name}_blob.c")
    set(_bin  "${B}/demo/${name}")

    add_custom_command(
        OUTPUT "${_obj}"
        COMMAND "${CMAKE_COMMAND}" -E make_directory "${B}/obj/demo"
        COMMAND "${KCC}" ${SDK_FLAGS} -c "${_src}" -o "${_obj}"
        DEPENDS "${_src}" "${S}/include/kernex.h" "${S}/include/syscall.h"
        VERBATIM
    )
    add_custom_command(
        OUTPUT "${_ko}"
        COMMAND "${CMAKE_COMMAND}" -E make_directory "${B}/demo"
        COMMAND "${KLD}" -r -T "${S}/src/sdk/ko.lds" -u init_module -u cleanup_module -u __this_module
                -o "${_ko}" "${_obj}" "${B}/libkernex.a"
        COMMAND "${PY}" "${S}/tools/check.py" --mode=ko --elf "${_ko}" --readelf "${KREADELF}"
        DEPENDS "${_obj}" "${B}/libkernex.a" "${S}/src/sdk/ko.lds" "${S}/tools/check.py"
        VERBATIM
    )
    add_custom_command(
        OUTPUT "${_blob}"
        COMMAND "${PY}" "${S}/tools/pack.py" --ko "${_ko}" --objcopy "${KOBJCOPY}" --out "${_blob}"
        DEPENDS "${_ko}" "${S}/tools/pack.py"
        VERBATIM
    )

    set(_user_srcs "${_blob}")
    set(_user_deps "${_blob}" "${B}/libcortex.a")
    if("${ARGN}" STREQUAL "WITH_APP")
        list(PREPEND _user_srcs "${_src}")
        list(APPEND _user_deps "${_src}" "${S}/include/kernex.h")
    endif()

    add_custom_command(
        OUTPUT "${_bin}"
        COMMAND "${UCC}" ${CORTEX_FLAGS} -pie ${_user_srcs} "${B}/libcortex.a" -lz -o "${_bin}"
        DEPENDS ${_user_deps}
        VERBATIM
    )
    list(APPEND DEMO_BINS "${_bin}")
    set(DEMO_BINS "${DEMO_BINS}" PARENT_SCOPE)
endfunction()

kx_add_demo(mini)
kx_add_demo(hook)
kx_add_demo(hwbp)
kx_add_demo(probe)
kx_add_demo(rpc WITH_APP)

add_custom_target(kernex ALL DEPENDS "${B}/libkernex.a" "${B}/libcortex.a" ${DEMO_BINS})

add_custom_target(dist
    COMMAND "${CMAKE_COMMAND}" -E rm -rf "${B}/dist"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${B}/dist/include/bin" "${B}/dist/tools"
    COMMAND "${CMAKE_COMMAND}" -E copy "${S}/include/kernex.h" "${S}/include/syscall.h" "${B}/dist/include/"
    COMMAND "${CMAKE_COMMAND}" -E copy "${B}/libkernex.a" "${B}/libcortex.a" "${B}/kx_hub.elf" "${B}/dist/include/bin/"
    COMMAND "${CMAKE_COMMAND}" -E copy
            "${S}/tools/check.py" "${S}/tools/pack.py" "${S}/tools/sym.py"
            "${S}/tools/kernex.cmake" "${S}/src/sdk/ko.lds" "${B}/dist/tools/"
    DEPENDS kernex
    VERBATIM
)
