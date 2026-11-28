package(default_visibility = ["//visibility:public"])

exports_files([
    "binl64/wasm",
    "binl64/wcc",
    "binl64/wcl",
    "binl64/wcc386",
    "binl64/wlink",
])

filegroup(
    name = "os2_c_runtime",
    srcs = glob([
        "binl64/**",
        "h/**",
        "lib286/**",
        "lib386/**",
    ]),
)

alias(
    name = "c_runtime",
    actual = ":os2_c_runtime",
)
