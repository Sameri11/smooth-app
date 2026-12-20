load("@rules_flutter_android//flutter:defs.bzl", "flutter_native_contribution")

def dart_ping_recipe(name, info):
    if info.version != "10.0.2":
        fail("dart_ping empty recipe checked 10.0.2, resolved {}".format(info.version))
    flutter_native_contribution(name = name + "_flutter_native", empty = True)
    native.filegroup(name = name, srcs = [])
