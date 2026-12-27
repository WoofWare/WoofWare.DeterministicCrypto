# WoofWare.DeterministicCrypto

Cryptographic algorithms as pure functions over immutable values, for simulation, testing and replay.
`README.md` says what is guaranteed, and why it is not for protecting real secrets.

## About this file

This file holds only what applies across the repository.
Do not add inventories (of files, algorithms, tests) or anything else that grows as the codebase does: a file's purpose goes in its own docstring, and the library's contract goes in `README.md`.

## Build commands

```bash
# Build (uses Nix for reproducible environment)
nix develop --command dotnet build

# Run tests
nix develop --command dotnet test
nix develop --command dotnet test --configuration Release

# Run a single test (see "NUnit bugs" for rationale)
nix develop --command dotnet build && nix develop --command dotnet woofware.nunittestrunner WoofWare.DeterministicCrypto.Test/bin/Debug/net11.0/WoofWare.DeterministicCrypto.Test.dll --filter "FullyQualifiedName~TestSurface"

# Format F# code
nix develop --command dotnet fantomas .

# Format Nix code
nix develop --command alejandra .

# Run analyzers
./analyzers/run.sh

# Pack NuGet
nix develop --command dotnet pack --configuration Release

# Regenerate nix/deps.json after changing a package reference
nix build .#default.fetch-deps && ./result nix/deps.json
```

After a change to the public API, run the `Explicit` test `Update API surface` to rewrite `SurfaceBaseline.txt`, and review the diff.

### NUnit bugs

NUnit's filtering cannot match test names containing special characters such as spaces.
Instead of `dotnet test`, build and then run `woofware.nunittestrunner`, whose `--filter` takes the same syntax as `dotnet test` but parses it correctly.

## The contract

* **An answer depends only on the arguments.** Randomness comes in through `RandomSource`, and from nowhere else. `TestLibraryIsHostFree` holds the assembly to the members of .NET in `hostFreeMembers.txt`. Before adding one, make sure that its answer does not depend on the machine, the culture or the time.
* **State is immutable.** A running computation can be kept, and continued more than once.
* **The library knows standards, not implementations.** What OpenSSL or .NET does differently from the standard is for the caller to model. WoofWare.PawPrint, for instance, does so for OpenSSL.
* **What a caller must not get wrong is checked.** A type that promises something, such as `EcPublicKey`, can only be made by functions that establish it. An argument that breaks a documented rule is an `ArgumentException`, and so is a default `ImmutableArray`, for the parameter it was given to: add each new array parameter to `TestArguments`. What an honest caller can meet with, such as a ciphertext that does not decrypt, is a `Result` or an `Option`.
* **An operation that rejects random bytes draws again for itself**, through `RandomSource.untilSome`. Parameters that no bytes could satisfy are refused before anything is drawn.
* Constant time is not a goal. Say so rather than suggest otherwise.

## Tests

The tests use NUnit, FsCheck and FsUnitTyped.

* The host's `System.Security.Cryptography` is the oracle wherever it has the algorithm. Prefer a property over generated inputs to examples, and assert with `CoverageSample` that the inputs reach the cases that matter.
* What is random cannot be compared with the host's. Test that the host accepts ours, and that we accept the host's.
* macOS's .NET has no SHA-3 or SHAKE, so those comparisons are skipped there. CI runs on Linux too, where they are not. `TestSha3` and `TestShake` compare with recorded answers everywhere.
* Test each algorithm with published vectors as well, and say where they come from.
* Run the suite in both Debug and Release.

## Code style

* Warnings are treated as errors (`TreatWarningsAsErrors`); F# formatting is Fantomas's (config in `.editorconfig`).
* Functions should be fully type-annotated, to give the most helpful error messages on type mismatches.
* Prefer to fully-qualify discriminated union cases in `match` statements, and always fully-qualify enum cases.
* A docstring holds only what a caller needs. Reasoning about the implementation goes in an inline comment.
* A measurement may go in an inline comment, but never in a docstring. When a change makes a comment false, correct it or delete it in that change.
* No backward-looking or review-focused narrative comments: don't describe what the code used to look like, or alternatives that were not taken.
* Avoid the words "load-bearing" and "seam"; say specifically what you mean.
