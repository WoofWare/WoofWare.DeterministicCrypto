# WoofWare.DeterministicCrypto

[![NuGet version](https://img.shields.io/nuget/v/WoofWare.DeterministicCrypto.svg?style=flat-square)](https://www.nuget.org/packages/WoofWare.DeterministicCrypto)
[![GitHub Actions status](https://github.com/WoofWare/WoofWare.DeterministicCrypto/actions/workflows/ci.yaml/badge.svg)](https://github.com/WoofWare/WoofWare.DeterministicCrypto/actions?query=branch%3Amain)
[![License file](https://img.shields.io/github/license/WoofWare/WoofWare.DeterministicCrypto)](https://github.com/WoofWare/WoofWare.DeterministicCrypto/blob/main/LICENSE.md)

Cryptographic algorithms as pure functions over immutable values, for simulation, testing and replay.

> **Do not protect anything real with this.**
> It's intended to compute the right answers, but it will not keep anything secret while it does so.
> Also I draw your attention to the MIT licence: "WITHOUT WARRANTY OF ANY KIND... INCLUDING... FITNESS FOR A PARTICULAR PURPOSE".

This project was written for [WoofWare.PawPrint](https://github.com/WoofWare/WoofWare.PawPrint), a deterministic .NET runtime.
A program running there has to get the same digests, keys and signatures every time it is replayed, on any machine, and it must be possible to stop it half way through a hash and continue it twice.
(If we delegated to the OS, we would have to jump through hoops to get a copyable running state, and it would draw randomness from sources outside PawPrint's control.)

WoofWare.DeterministicCrypto depends on nothing but .NET's base library and `FSharp.Core`, and does not call `System.Security.Cryptography`.

## What there is

Most, though not all, of what `System.Security.Cryptography` implements.

| | |
|---|---|
| Hashes | MD5, SHA-1, SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-384, SHA3-512, SHAKE128, SHAKE256 |
| Over any of the fixed-length hashes | HMAC, PBKDF2, HKDF, KBKDF (counter mode) |
| Block ciphers | AES and triple DES, in ECB, CBC, CFB8 and full-block CFB, without padding |
| Authenticated ciphers | AES-GCM and ChaCha20-Poly1305, with 12-byte nonces |
| RSA | key generation, PKCS#1 v1.5 and PSS signatures, PKCS#1 v1.5 and OAEP encryption, PKCS#8 and SubjectPublicKeyInfo |
| Elliptic curves | ECDSA and ECDH over P-256, P-384 and P-521 |

## Usage

In general, we explicitly represent in-progress computations using immutable data structures, so you can always recover the previous state of the computation.

```fsharp
open System.Collections.Immutable
open System.Text
open WoofWare.DeterministicCrypto

let bytes (s : string) : ImmutableArray<byte> =
    ImmutableArray.CreateRange (Encoding.UTF8.GetBytes s)

let hello = DigestState.fresh DigestAlgorithm.Sha256 |> DigestState.update (bytes "hello")

let helloWorld = hello |> DigestState.update (bytes " world") |> DigestState.digest
// That line didn't consume the original `hello`, so it can be reused:
let helloThere = hello |> DigestState.update (bytes " there") |> DigestState.digest
```

Randomness is explicitly controlled: an operation that needs randomness takes a `RandomSource<'state>`, essentially a function which projects the `'state` into random bytes and then updates the `'state` ready for the next randomness draw.
(The exceptions are `RsaSignature.signPss` and `RsaEncryption.encryptOaep`: they use a fixed number of random bytes, so they take the bytes themselves.)

```fsharp
// A randomness source which outputs essentially "the hash of an incrementing counter".
// The "state" is therefore an int, namely the counter.
let source : RandomSource<int> =
    fun length count ->
        let bytes =
            Shake.empty ShakeStrength.Bits256
            |> Shake.update (bytes $"my seed, %d{count}")
            |> Shake.output
            |> Shake.read length
            |> fst

        bytes, count + 1

let key, afterKey = EcPrivateKey.generate EcCurve.P256 source 0

let hash = DigestState.fresh DigestAlgorithm.Sha256 |> DigestState.update (bytes "message") |> DigestState.digest
let signature, afterSignature = EcdsaSignature.sign key hash source afterKey

EcdsaSignature.verify (EcPrivateKey.publicKey key) hash signature // true
```

It's intended for `'state` and the projection to be deterministic (and therefore to support replay), but if you like, instead `'state` can be `unit` and you can just call out to `System.Random`, if you don't care about computations being replayable or thread-safe.

## Guarantees

Here's what we try to accomplish:

* The output is a pure function of the input. No reading of ambient state from the host (except `ToString`, which formats numbers in the current culture, and `GetHashCode`, which .NET may seed differently in each process).
* Standards-compliant numerical results. We generate many tests that .NET decrypts our messages and accepts our signatures, and vice versa.

Note that upgrading WoofWare.DeterministicCrypto may change keys and signatures from a given source of randomness, in general.
The computations are the same across runs of a *given* version of the library, but we don't consider "precisely how we consume your supplied randomness" to form part of our contract.

## DO NOT USE THIS FOR REAL CRYPTO OPERATIONS

* **It is not constant-time.** How long an operation takes, and which memory it touches, depend on the secrets in every way you could imagine.
* **It cannot forget a secret.** Keys live in immutable values on the managed heap until the garbage collector reuses the memory, which may have been copied about in the meantime.
* **It uses your supplied randomness, which is probably not random.** Keys made from predictable bytes are predictable keys.
* **It is slow.**
* **Nobody has audited it.**

For real secrets, use `System.Security.Cryptography`.

## Licence

WoofWare.DeterministicCrypto is licensed to you under the MIT licence; see [LICENSE.md](https://github.com/WoofWare/WoofWare.DeterministicCrypto/blob/main/LICENSE.md).

## Slop status

Written entirely by Claude Opera 5.5 and 5.6.
I haven't read the code.
