const std = @import("std");

const Build = std.Build;

pub fn build(b: *Build) !void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const pcre2 = buildPCRE2(b, target, optimize);

    const module = b.addModule("root", .{
        .root_source_file = b.path("src/lib.zig"),
        .target = target,
        .optimize = optimize,
    });
    module.linkLibrary(pcre2);

    const tests = b.addTest(.{
        .root_module = module,
    });

    const run_tests = b.addRunArtifact(tests);

    const test_step = b.step("test", "Run zig-luau tests");

    test_step.dependOn(&run_tests.step);
}

pub fn buildPCRE2(
    b: *Build,
    target: Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) *Build.Step.Compile {
    const upstream = b.dependency("pcre2", .{});

    const mod = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    const lib = b.addLibrary(.{
        .name = "pcre2",
        .linkage = .static,
        .root_module = mod,
    });

    const generated = b.addWriteFiles();
    const chartables = generated.addCopyFile(upstream.path("src/pcre2_chartables.c.dist"), "pcre2_chartables.c");
    _ = generated.addCopyFile(upstream.path("src/pcre2.h.generic"), "pcre2.h");

    const config_header = b.addConfigHeader(.{
        .style = .{
            .cmake = upstream.path("src/config-cmake.h.in"),
        },
        .include_path = "config.h",
    }, .{
        .HAVE_ASSERT_H = true,
        .HAVE_UNISTD_H = (target.result.os.tag != .windows),
        .HAVE_WINDOWS_H = (target.result.os.tag == .windows),
        .HAVE_STDATOMIC_H = true,
        .HAVE_BUILTIN_ASSUME = null,
        .HAVE_BUILTIN_MUL_OVERFLOW = true,
        .HAVE_BUILTIN_UNREACHABLE = true,
        .HAVE_ATTRIBUTE_UNINITIALIZED = true,

        .SUPPORT_PCRE2_8 = true,
        .SUPPORT_PCRE2_16 = false,
        .SUPPORT_PCRE2_32 = false,
        .SUPPORT_UNICODE = true,
        .SUPPORT_JIT = false,

        .PCRE2_EXPORT = null,
        .PCRE2_LINK_SIZE = 2,
        .PCRE2_HEAP_LIMIT = 20000000,
        .PCRE2_MATCH_LIMIT = 10000000,
        .PCRE2_MATCH_LIMIT_DEPTH = "MATCH_LIMIT",
        .PCRE2_MAX_VARLOOKBEHIND = 255,
        .NEWLINE_DEFAULT = 2,
        .PCRE2_PARENS_NEST_LIMIT = 250,
        .PCRE2GREP_BUFSIZE = 20480,
        .PCRE2GREP_MAX_BUFSIZE = 1048576,
    });

    mod.addConfigHeader(config_header);
    mod.addCMacro("PCRE2_CODE_UNIT_WIDTH", "8");
    mod.addCMacro("PCRE2_STATIC", "");
    mod.addCMacro("HAVE_CONFIG_H", "");

    mod.addIncludePath(generated.getDirectory());
    mod.addIncludePath(upstream.path("src"));
    mod.addCSourceFiles(.{
        .root = upstream.path("src"),
        .files = &PCRE2_SOURCE_FILES,
        .flags = &.{"-std=c11"},
    });
    mod.addCSourceFile(.{
        .file = chartables,
        .flags = &.{"-std=c11"},
    });

    return lib;
}

const PCRE2_SOURCE_FILES = [_][]const u8{
    "pcre2_auto_possess.c",
    "pcre2_chkdint.c",
    "pcre2_compile.c",
    "pcre2_compile_cgroup.c",
    "pcre2_compile_class.c",
    "pcre2_config.c",
    "pcre2_context.c",
    "pcre2_convert.c",
    "pcre2_dfa_match.c",
    "pcre2_error.c",
    "pcre2_extuni.c",
    "pcre2_find_bracket.c",
    "pcre2_jit_compile.c",
    "pcre2_maketables.c",
    "pcre2_match.c",
    "pcre2_match_data.c",
    "pcre2_match_next.c",
    "pcre2_newline.c",
    "pcre2_ord2utf.c",
    "pcre2_pattern_info.c",
    "pcre2_script_run.c",
    "pcre2_serialize.c",
    "pcre2_string_utils.c",
    "pcre2_study.c",
    "pcre2_substitute.c",
    "pcre2_substring.c",
    "pcre2_tables.c",
    "pcre2_ucd.c",
    "pcre2_valid_utf.c",
    "pcre2_xclass.c",
};
