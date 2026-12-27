namespace WoofWare.DeterministicCrypto.Test

open System
open System.Collections.Immutable
open System.Security.Cryptography
open FSharp.Reflection
open FsCheck
open FsCheck.FSharp
open FsUnitTyped
open NUnit.Framework
open WoofWare.DeterministicCrypto

/// KBKDF in counter mode over HMAC, which is `SP800108HmacCounterKdf`, against the host's.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestKbkdf =

    let private hex (bytes : byte seq) : string =
        Convert.ToHexString(Seq.toArray bytes).ToLowerInvariant()

    /// SP 800-108's definition, over the host's HMAC-MD5: the BCL offers no KBKDF over MD5.
    let private hostMd5 (key : byte[]) (label : byte[]) (context : byte[]) (length : int) : byte[] =
        let bigEndian (i : int) : byte[] =
            [| byte (i >>> 24) ; byte (i >>> 16) ; byte (i >>> 8) ; byte i |]

        Seq.initInfinite (fun i ->
            HMACMD5.HashData (
                key,
                Array.concat [ bigEndian (i + 1) ; label ; [| 0uy |] ; context ; bigEndian (8 * length) ]
            )
        )
        |> Seq.concat
        |> Seq.take length
        |> Seq.toArray

    let private host
        (algorithm : DigestAlgorithm)
        (key : byte[])
        (label : byte[])
        (context : byte[])
        (length : int)
        : byte[]
        =
        let viaBcl (name : HashAlgorithmName) : byte[] =
            SP800108HmacCounterKdf.DeriveBytes (key, name, label, context, length)

        match algorithm with
        | DigestAlgorithm.Md5 -> hostMd5 key label context length
        | DigestAlgorithm.Sha1 -> viaBcl HashAlgorithmName.SHA1
        | DigestAlgorithm.Sha256 -> viaBcl HashAlgorithmName.SHA256
        | DigestAlgorithm.Sha384 -> viaBcl HashAlgorithmName.SHA384
        | DigestAlgorithm.Sha512 -> viaBcl HashAlgorithmName.SHA512
        | DigestAlgorithm.Sha3_256 -> viaBcl HashAlgorithmName.SHA3_256
        | DigestAlgorithm.Sha3_384 -> viaBcl HashAlgorithmName.SHA3_384
        | DigestAlgorithm.Sha3_512 -> viaBcl HashAlgorithmName.SHA3_512

    /// Every case of the union, so that a digest cannot be added without its KBKDF being tested.
    let private algorithms : DigestAlgorithm list =
        FSharpType.GetUnionCases typeof<DigestAlgorithm>
        |> Seq.map (fun case -> FSharpValue.MakeUnion (case, [||]) |> unbox<DigestAlgorithm>)
        |> List.ofSeq

    /// The parts of an implementation the comparison with the host must be seen to reach.
    [<RequireQualifiedAccess>]
    type private KbkdfPath =
        | NoKey
        | NoLabel
        | NoContext
        /// An output that takes several blocks, the last cut short.
        | PartialLastBlock
        | WholeBlocks

    let private genBytes : Gen<byte[]> =
        Gen.oneof [ Gen.constant 0 ; Gen.choose (1, 200) ]
        >>= fun length -> Gen.arrayOfLength length (Gen.choose (0, 255) |> Gen.map byte)

    [<TestCaseSource(nameof algorithms)>]
    let ``derived keys are the host's`` (algorithm : DigestAlgorithm) : unit =
        HostDigest.require algorithm
        let digestSize = DigestAlgorithm.digestSize algorithm

        let genLength =
            Gen.oneof
                [
                    Gen.choose (1, 4) |> Gen.map (fun blocks -> blocks * digestSize)
                    Gen.choose (1, 300)
                    // The counter goes past one byte.
                    Gen.choose (256 * digestSize, 258 * digestSize)
                ]

        let property
            (cover : KbkdfPath -> unit)
            ((key : byte[], label : byte[]), (context : byte[], length : int))
            : unit
            =
            Kbkdf.derive
                algorithm
                (ImmutableArray.CreateRange key)
                (ImmutableArray.CreateRange label)
                (ImmutableArray.CreateRange context)
                length
            |> hex
            |> shouldEqual (hex (host algorithm key label context length))

            if key.Length = 0 then
                cover KbkdfPath.NoKey

            if label.Length = 0 then
                cover KbkdfPath.NoLabel

            if context.Length = 0 then
                cover KbkdfPath.NoContext

            if length % digestSize = 0 then
                cover KbkdfPath.WholeBlocks
            elif length > digestSize then
                cover KbkdfPath.PartialLastBlock

        let coverage =
            CoverageSample.check
                (Config.QuickThrowOnFailure.WithMaxTest 300)
                (Arb.fromGen (Gen.zip (Gen.zip genBytes genBytes) (Gen.zip genBytes genLength)))
                property

        for path in
            [
                KbkdfPath.NoKey
                KbkdfPath.NoLabel
                KbkdfPath.NoContext
                KbkdfPath.PartialLastBlock
                KbkdfPath.WholeBlocks
            ] do
            coverage.Count path |> shouldBeGreaterThan 30
