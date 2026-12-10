"""Run a test target in Bazel's host platform configuration."""

def _host_transition_impl(_settings, _attr):
    return {"//command_line_option:platforms": str(Label("@platforms//host"))}

_host_transition = transition(
    implementation = _host_transition_impl,
    inputs = [],
    outputs = ["//command_line_option:platforms"],
)

def _host_platform_test_impl(ctx):
    target = ctx.attr.test[0]
    test = target[DefaultInfo]
    launcher = ctx.actions.declare_file(ctx.label.name)
    ctx.actions.symlink(
        output = launcher,
        target_file = test.files_to_run.executable,
        is_executable = True,
    )
    providers = [DefaultInfo(
        executable = launcher,
        files = depset([launcher], transitive = [test.files]),
        runfiles = test.default_runfiles,
    )]
    if RunEnvironmentInfo in target:
        providers.append(target[RunEnvironmentInfo])
    return providers

host_platform_test = rule(
    implementation = _host_platform_test_impl,
    attrs = {
        "test": attr.label(cfg = _host_transition, mandatory = True),
        "_allowlist_function_transition": attr.label(
            default = "@bazel_tools//tools/allowlists/function_transition_allowlist",
        ),
    },
    test = True,
    doc = "Forwards a test executable built for @platforms//host.",
)

# Embed the freestanding arch supervisor in a host binary without rebuilding
# the host kernel for the supervisor's 32-bit target.
def _metal_transition_impl(_settings, _attr):
    return {"//command_line_option:platforms": str(Label("//toolchain:i686_retro_none"))}

_metal_transition = transition(
    implementation = _metal_transition_impl,
    inputs = [],
    outputs = ["//command_line_option:platforms"],
)
def _metal_artifact_impl(ctx):
    return [DefaultInfo(files = ctx.attr.target[0][DefaultInfo].files)]
metal_artifact = rule(
    implementation = _metal_artifact_impl,
    attrs = {
        "target": attr.label(cfg = _metal_transition, mandatory = True),
        "_allowlist_function_transition": attr.label(default = "@bazel_tools//tools/allowlists/function_transition_allowlist"),
    },
)

host_artifact = rule(
    implementation = _metal_artifact_impl,
    attrs = {
        "target": attr.label(cfg = _host_transition, mandatory = True),
        "_allowlist_function_transition": attr.label(default = "@bazel_tools//tools/allowlists/function_transition_allowlist"),
    },
)
