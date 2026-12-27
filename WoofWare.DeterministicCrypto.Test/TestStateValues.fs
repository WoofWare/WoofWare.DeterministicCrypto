namespace WoofWare.DeterministicCrypto.Test

open System
open System.Collections.Immutable
open System.Reflection
open FSharp.Reflection
open FsCheck
open FsCheck.FSharp
open FsUnitTyped
open NUnit.Framework
open WoofWare.DeterministicCrypto

/// What F#'s `=`, `hash` and `compare` do with the library's own values.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestStateValues =

    let private flags : BindingFlags =
        BindingFlags.Public
        ||| BindingFlags.NonPublic
        ||| BindingFlags.Instance
        ||| BindingFlags.Static

    let private libraryTypes : Type list =
        typeof<DigestAlgorithm>.Assembly.GetTypes()
        |> Seq.filter (fun t -> FSharpType.IsRecord (t, flags) || FSharpType.IsUnion (t, flags))
        // The cases of a union are nested in it, and are unions themselves.
        |> Seq.filter (fun t -> isNull t.BaseType || not (FSharpType.IsUnion (t.BaseType, flags)))
        |> List.ofSeq

    /// Whether a value of type `t` has an `ImmutableArray` in it, at any depth.
    let rec private holdsArray (t : Type) : bool =
        if
            t.IsGenericType
            && t.GetGenericTypeDefinition () = typedefof<ImmutableArray<byte>>
        then
            true
        elif t.IsGenericParameter || t.Assembly <> typeof<DigestAlgorithm>.Assembly then
            false
        elif FSharpType.IsRecord (t, flags) then
            FSharpType.GetRecordFields (t, flags)
            |> Array.exists (fun field -> holdsArray field.PropertyType)
        elif FSharpType.IsUnion (t, flags) then
            FSharpType.GetUnionCases (t, flags)
            |> Array.exists (fun case -> case.GetFields () |> Array.exists (fun field -> holdsArray field.PropertyType))
        else
            false

    /// `ImmutableArray` throws when it is asked to order arrays of different lengths.
    [<Test>]
    let ``no type that has an array in it offers an order`` () : unit =
        let holders = libraryTypes |> List.filter holdsArray

        for known in
            [
                typeof<DigestState>
                typeof<HmacState>
                typeof<AeadKey>
                typeof<BlockCipherState>
            ] do
            holders |> shouldContain known

        holders
        |> List.filter (fun t -> typeof<IComparable>.IsAssignableFrom t)
        |> List.map (fun t -> t.Name)
        |> shouldEqual []

    let private ofBytes (bytes : byte[]) : ImmutableArray<byte> = ImmutableArray.CreateRange bytes

    /// `feed` some bytes to a state that starts as `fresh`, all at once and in two parts.
    let private isTheSameInAnyChunking
        (fresh : 'state)
        (feed : ImmutableArray<byte> -> 'state -> 'state)
        (bytes : byte[], split : int)
        : unit
        =
        let split = split % (bytes.Length + 1)
        let whole = feed (ofBytes bytes) fresh

        let parts =
            fresh
            |> feed (ofBytes (Array.truncate split bytes))
            |> feed (ofBytes (Array.skip split bytes))

        (whole = parts) |> shouldEqual true
        hash whole |> shouldEqual (hash parts)
        // One more byte is another state, even where the arrays in it come to be of another length.
        (whole = feed (ofBytes [| 0uy |]) whole) |> shouldEqual false

    let private states : TestCaseData list =
        let key (length : int) : ImmutableArray<byte> = ofBytes (Array.init length byte)

        let case (name : string) (property : byte[] * int -> unit) : TestCaseData =
            TestCaseData(property).SetArgDisplayNames name

        [
            for algorithm in
                [
                    DigestAlgorithm.Md5
                    DigestAlgorithm.Sha1
                    DigestAlgorithm.Sha256
                    DigestAlgorithm.Sha384
                    DigestAlgorithm.Sha512
                    DigestAlgorithm.Sha3_256
                ] do
                case
                    (string<DigestAlgorithm> algorithm)
                    (isTheSameInAnyChunking (DigestState.fresh algorithm) DigestState.update)

            case "HMAC" (isTheSameInAnyChunking (HmacState.create DigestAlgorithm.Sha256 (key 5)) HmacState.update)
            case "SHAKE" (isTheSameInAnyChunking (Shake.empty ShakeStrength.Bits128) Shake.update)

            for mode in
                [
                    BlockCipherMode.Ecb
                    BlockCipherMode.Cbc
                    BlockCipherMode.Cfb8
                    BlockCipherMode.CfbBlock
                ] do
                for cipher in [ BlockCipher.Aes AesKeySize.Aes192 ; BlockCipher.TripleDes ] do
                    let fresh =
                        BlockCipherState.create
                            cipher
                            mode
                            CipherDirection.Encrypt
                            (key 24)
                            (key (BlockCipher.ivLength mode cipher))

                    case
                        $"%O{cipher}-%O{mode}"
                        (isTheSameInAnyChunking fresh (fun bytes -> BlockCipherState.update bytes >> snd))

            for cipher in [ AeadCipher.AesGcm AesKeySize.Aes256 ; AeadCipher.ChaCha20Poly1305 ] do
                let fresh =
                    AeadMessage.create CipherDirection.Encrypt (AeadKey.expand cipher (key 32)) (key 12)

                case $"%O{cipher}, text" (isTheSameInAnyChunking fresh (fun bytes -> AeadMessage.update bytes >> snd))
                case $"%O{cipher}, associated" (isTheSameInAnyChunking fresh AeadMessage.associate)
        ]

    [<TestCaseSource(nameof states)>]
    let ``states are equal when they have been fed the same`` (property : byte[] * int -> unit) : unit =
        let gen =
            Gen.zip
                (Gen.choose (0, 300)
                 |> Gen.bind (fun length -> Gen.arrayOfLength length (Gen.choose (0, 255) |> Gen.map byte)))
                (Gen.choose (0, 300))

        Check.One (Config.QuickThrowOnFailure, Prop.forAll (Arb.fromGen gen) property)
