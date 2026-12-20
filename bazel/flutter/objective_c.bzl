load("@rules_flutter_android//flutter:defs.bzl", "flutter_native_contribution")

def objective_c_recipe(name, info):
    if info.version != "9.6.4":
        fail("objective_c empty recipe checked 9.6.4, resolved {}".format(info.version))
    flutter_native_contribution(name = name + "_flutter_native", empty = True)
    native.filegroup(name = name, srcs = [])
