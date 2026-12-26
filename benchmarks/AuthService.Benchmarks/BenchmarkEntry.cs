using BenchmarkDotNet.Configs;
using BenchmarkDotNet.Jobs;
using BenchmarkDotNet.Running;
using BenchmarkDotNet.Toolchains.InProcess.Emit;

namespace AuthService.Benchmarks;

/// <summary>
/// Entry point (not top-level statements: the API already has a type named Program).
/// In-process toolchain: the benchmarks host the real API (TestServer) and share the repo's central package
/// management, so BenchmarkDotNet must not generate and build a separate project.
/// Usage: dotnet run -c Release --project benchmarks/AuthService.Benchmarks -- --filter '*'
/// </summary>
public static class BenchmarkEntry
{
    public static void Main(string[] args)
    {
        // WebApplicationFactory looks for the API content root next to the solution; point it at src/AuthService.Api.
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "AuthService.sln")))
        {
            root = root.Parent;
        }

        if (root is not null)
        {
            Environment.SetEnvironmentVariable("ASPNETCORE_TEST_CONTENTROOT_AUTHSERVICE_API", Path.Combine(root.FullName, "src", "AuthService.Api"));
        }

        var config = DefaultConfig.Instance
            .AddJob(Job.Default
                .WithToolchain(InProcessEmitToolchain.Instance)
                .WithWarmupCount(3)
                .WithIterationCount(10)
                .WithId("InProcess"))
            .WithOptions(ConfigOptions.DisableOptimizationsValidator);

        BenchmarkSwitcher.FromAssembly(typeof(BenchmarkEntry).Assembly).Run(args, config);
    }
}
