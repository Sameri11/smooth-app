load("@rules_android//rules:rules.bzl", "android_library")
load("@rules_foreign_cc//foreign_cc:defs.bzl", "cmake")
load("@rules_flutter_android//flutter:defs.bzl", "flutter_native_contribution")

_NDK = Label("@androidndk_cmake//:ndk_source_properties")

def flutter_zxing_recipe(name, info):
    android_library(
        name = name,
        srcs = [],
        manifest = info.android_manifest,
        custom_package = info.namespace,
        exports_manifest = True,
        deps = info.plugin_deps + info.coordinates,
    )
    native.filegroup(name = name + "_sources", srcs = info.all_files)
    libraries = {}
    for abi in info.abis:
        target = name + "_native_" + abi
        cmake(
            name = target,
            lib_source = ":" + name + "_sources",
            build_data = [_NDK],
            working_directory = "src",
            cache_entries = {
                "CMAKE_TOOLCHAIN_FILE": "$$(dirname $$(realpath $$EXT_BUILD_ROOT$$/$(execpath %s)))/build/cmake/android.toolchain.cmake" % _NDK,
                "ANDROID_ABI": abi,
                "ANDROID_PLATFORM": "android-%s" % info.api_level,
                "CMAKE_SHARED_LINKER_FLAGS": "-Wl,-z,max-page-size=16384 -Wl,--strip-all",
            },
            generate_args = ["-GNinja"],
            install = False,
            out_shared_libs = ["libflutter_zxing.so"],
            postfix_script = "mkdir -p $$INSTALLDIR/lib && cp libflutter_zxing.so $$INSTALLDIR/lib/",
        )
        native.filegroup(
            name = target + "_so",
            srcs = [":" + target],
            output_group = "libflutter_zxing.so",
        )
        libraries[abi] = ":" + target + "_so"
    flutter_native_contribution(name = name + "_flutter_native", libraries = libraries)
