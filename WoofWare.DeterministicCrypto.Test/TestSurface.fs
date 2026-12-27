namespace WoofWare.DeterministicCrypto.Test

open System.Reflection
open NUnit.Framework
open ApiSurface
open WoofWare.DeterministicCrypto

[<TestFixture>]
module TestSurface =
    let assembly : Assembly = typeof<DigestAlgorithm>.Assembly

    [<Test>]
    let ``Ensure API surface has not been modified`` () = ApiSurface.assertIdentical assembly

    [<Test ; Explicit>]
    let ``Update API surface`` () =
        ApiSurface.writeAssemblyBaseline assembly

    // It takes the documentation of a union's cases for that of members that do not exist.
    [<Test ; Explicit "ApiSurface does not understand the documentation of union cases">]
    let ``Ensure public API is fully documented`` () =
        DocCoverage.assertFullyDocumented assembly

    [<Test>]
    // https://github.com/nunit/nunit3-vs-adapter/issues/876
    let ``EnsureVersionIsMonotonic`` () =
        MonotonicVersion.validate assembly "WoofWare.DeterministicCrypto"
