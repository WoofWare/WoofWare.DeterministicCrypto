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

/// HMAC over every digest, against the host's implementation of the same function.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestHmacState =

    /// One of a standard's test cases.
    type private KnownAnswer =
        {
            Key : byte[]
            Message : byte[]
            /// It may be only the start of the MAC.
            Mac : string
        }

    /// What a test needs to know of an algorithm, stated independently of the implementation.
    type private Expected =
        {
            Host : byte[] -> byte[] -> byte[]
            /// Bytes in a block of the digest, beyond which a key is replaced by its digest.
            BlockSize : int
            KnownAnswers : KnownAnswer list
        }

    let private ascii (s : string) : byte[] = Text.Encoding.ASCII.GetBytes s

    let private expected (algorithm : DigestAlgorithm) : Expected =
        // Test cases 2 ("Jefe"), 3 (0xaa and 0xdd) and 6 (a key longer than the block), which RFC
        // 2202 and RFC 4231 state for each algorithm.
        let knownAnswers (keyLength : int) (longKey : int) (jefe : string) (repeated : string) (hashed : string) =
            [
                {
                    Key = ascii "Jefe"
                    Message = ascii "what do ya want for nothing?"
                    Mac = jefe
                }
                {
                    Key = Array.create keyLength 0xAAuy
                    Message = Array.create 50 0xDDuy
                    Mac = repeated
                }
                {
                    Key = Array.create longKey 0xAAuy
                    Message = ascii "Test Using Larger Than Block-Size Key - Hash Key First"
                    Mac = hashed
                }
            ]

        // NIST's "HMAC_SHA3-256.pdf" and its siblings, among the examples with intermediate values for FIPS 198-1. The
        // bytes of each key count up from 0. The last MAC of each is truncated.
        let nistAnswers (samples : (int * string * string) list) : KnownAnswer list =
            samples
            |> List.map (fun (keyLength, message, mac) ->
                {
                    Key = Array.init keyLength byte
                    Message = ascii message
                    Mac = mac
                }
            )

        match algorithm with
        | DigestAlgorithm.Md5 ->
            {
                Host = fun key message -> HMACMD5.HashData (key, message)
                BlockSize = 64
                KnownAnswers =
                    knownAnswers
                        16
                        80
                        "750c783e6ab0b503eaa86e310a5db738"
                        "56be34521d144c88dbb8c733f0e8b3f6"
                        "6b1ab7fe4bd7bf8f0b62e6ce61b9d0cd"
            }
        | DigestAlgorithm.Sha1 ->
            {
                Host = fun key message -> HMACSHA1.HashData (key, message)
                BlockSize = 64
                KnownAnswers =
                    knownAnswers
                        20
                        80
                        "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
                        "125d7342b9ac11cd91a39af48aa17b4f63f175d3"
                        "aa4ae5e15272d00e95705637ce8a3b55ed402112"
            }
        | DigestAlgorithm.Sha256 ->
            {
                Host = fun key message -> HMACSHA256.HashData (key, message)
                BlockSize = 64
                KnownAnswers =
                    knownAnswers
                        20
                        131
                        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
                        "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
                        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
            }
        | DigestAlgorithm.Sha384 ->
            {
                Host = fun key message -> HMACSHA384.HashData (key, message)
                BlockSize = 128
                KnownAnswers =
                    knownAnswers
                        20
                        131
                        "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649"
                        "88062608d3e6ad8a0aa2ace014c8a86f0aa635d947ac9febe83ef4e55966144b2a5ab39dc13814b94e3ab6e101a34f27"
                        "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952"
            }
        | DigestAlgorithm.Sha512 ->
            {
                Host = fun key message -> HMACSHA512.HashData (key, message)
                BlockSize = 128
                KnownAnswers =
                    knownAnswers
                        20
                        131
                        "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"
                        "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb"
                        "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598"
            }
        | DigestAlgorithm.Sha3_256 ->
            {
                Host = fun key message -> HMACSHA3_256.HashData (key, message)
                BlockSize = 136
                KnownAnswers =
                    nistAnswers
                        [
                            32,
                            "Sample message for keylen<blocklen",
                            "4fe8e202c4f058e8dddc23d8c34e467343e23555e24fc2f025d598f558f67205"
                            136,
                            "Sample message for keylen=blocklen",
                            "68b94e2e538a9be4103bebb5aa016d47961d4d1aa906061313b557f8af2c3faa"
                            168,
                            "Sample message for keylen>blocklen",
                            "9bcf2c238e235c3ce88404e813bd2f3a97185ac6f238c63d6229a00b07974258"
                            32,
                            "Sample message for keylen<blocklen, with truncated tag",
                            "c8dc7148d8c1423aa549105dafdf9cad"
                        ]
            }
        | DigestAlgorithm.Sha3_384 ->
            {
                Host = fun key message -> HMACSHA3_384.HashData (key, message)
                BlockSize = 104
                KnownAnswers =
                    nistAnswers
                        [
                            48,
                            "Sample message for keylen<blocklen",
                            "d588a3c51f3f2d906e8298c1199aa8ff6296218127f6b38a90b6afe2c5617725bc99987f79b22a557b6520db710b7f42"
                            104,
                            "Sample message for keylen=blocklen",
                            "a27d24b592e8c8cbf6d4ce6fc5bf62d8fc98bf2d486640d9eb8099e24047837f5f3bffbe92dcce90b4ed5b1e7e44fa90"
                            152,
                            "Sample message for keylen>blocklen",
                            "e5ae4c739f455279368ebf36d4f5354c95aa184c899d3870e460ebc288ef1f9470053f73f7c6da2a71bcaec38ce7d6ac"
                            48,
                            "Sample message for keylen<blocklen, with truncated tag",
                            "25f4bf53606e91af79d24a4bb1fd6aecd44414a30c8ebb0a"
                        ]
            }
        | DigestAlgorithm.Sha3_512 ->
            {
                Host = fun key message -> HMACSHA3_512.HashData (key, message)
                BlockSize = 72
                KnownAnswers =
                    nistAnswers
                        [
                            64,
                            "Sample message for keylen<blocklen",
                            "4efd629d6c71bf86162658f29943b1c308ce27cdfa6db0d9c3ce81763f9cbce5f7ebe9868031db1a8f8eb7b6b95e5c5e3f657a8996c86a2f6527e307f0213196"
                            72,
                            "Sample message for keylen=blocklen",
                            "544e257ea2a3e5ea19a590e6a24b724ce6327757723fe2751b75bf007d80f6b360744bf1b7a88ea585f9765b47911976d3191cf83c039f5ffab0d29cc9d9b6da"
                            136,
                            "Sample message for keylen>blocklen",
                            "5f464f5e5b7848e3885e49b2c385f0694985d0e38966242dc4a5fe3fea4b37d46b65ceced5dcf59438dd840bab22269f0ba7febdb9fcf74602a35666b2a32915"
                            64,
                            "Sample message for keylen<blocklen, with truncated tag",
                            "7bb06d859257b25ce73ca700df34c5cbef5c898bac91029e0b27975d4e526a08"
                        ]
            }

    /// Every case of the union, so that a digest cannot be added without its HMAC being tested.
    let private algorithms : DigestAlgorithm list =
        FSharpType.GetUnionCases typeof<DigestAlgorithm>
        |> Seq.map (fun case -> FSharpValue.MakeUnion (case, [||]) |> unbox<DigestAlgorithm>)
        |> List.ofSeq

    let private hex (bytes : byte seq) : string =
        Convert.ToHexString(Seq.toArray bytes).ToLowerInvariant()

    let private create (algorithm : DigestAlgorithm) (key : byte[]) : HmacState =
        HmacState.create algorithm (ImmutableArray.CreateRange key)

    let private feed (bytes : byte[]) (state : HmacState) : HmacState =
        HmacState.update (ImmutableArray.CreateRange bytes) state

    let private mac (state : HmacState) : string = hex (HmacState.mac state)

    [<TestCaseSource(nameof algorithms)>]
    let ``known answers`` (algorithm : DigestAlgorithm) : unit =
        let expected = expected algorithm

        expected.KnownAnswers |> List.length |> shouldBeGreaterThan 2

        // At most one is truncated.
        expected.KnownAnswers
        |> List.filter (fun case -> case.Mac.Length = 2 * DigestAlgorithm.digestSize algorithm)
        |> List.length
        |> shouldBeGreaterThan 2

        for case in expected.KnownAnswers do
            case.Mac.Length |> shouldBeGreaterThan 31
            let start (mac : string) : string = mac.Substring (0, case.Mac.Length)

            create algorithm case.Key
            |> feed case.Message
            |> mac
            |> start
            |> shouldEqual case.Mac

            if HostDigest.isSupported algorithm then
                hex (expected.Host case.Key case.Message) |> start |> shouldEqual case.Mac

    /// The parts of an implementation the comparison with the host must be seen to reach.
    [<RequireQualifiedAccess>]
    type private HmacPath =
        | EmptyKey
        /// A key padded with zeros to a block.
        | PaddedKey
        /// A key of exactly one block, which is used as it is.
        | WholeBlockKey
        /// A key replaced by its digest.
        | HashedKey

    let private genBytes (length : Gen<int>) : Gen<byte[]> =
        length
        >>= fun length -> Gen.arrayOfLength length (Gen.choose (0, 255) |> Gen.map byte)

    let private genKey (blockSize : int) : Gen<byte[]> =
        Gen.frequency
            [
                1, Gen.constant 0
                2, Gen.constant blockSize
                2, Gen.elements [ blockSize - 1 ; blockSize + 1 ]
                4, Gen.choose (1, 3 * blockSize)
            ]
        |> genBytes

    let private genMessage : Gen<byte[]> = Gen.choose (0, 400) |> genBytes

    /// The message in two pieces covers `HmacState`'s part in chunking; `TestDigestState` covers
    /// the digest's. A state is used three times: for the MAC of the first piece, to continue to the
    /// second, and to start again.
    [<TestCaseSource(nameof algorithms)>]
    let ``every use of a state agrees with the host`` (algorithm : DigestAlgorithm) : unit =
        HostDigest.require algorithm
        let expected = expected algorithm

        let property (cover : HmacPath -> unit) (key : byte[], first : byte[], second : byte[]) : unit =
            let fresh = create algorithm key
            mac fresh |> shouldEqual (hex (expected.Host key [||]))

            let prefix = feed first fresh
            mac prefix |> shouldEqual (hex (expected.Host key first))

            let whole = feed second prefix
            mac whole |> shouldEqual (hex (expected.Host key (Array.append first second)))

            HmacState.restart whole
            |> feed second
            |> mac
            |> shouldEqual (hex (expected.Host key second))

            cover (
                if key.Length = 0 then
                    HmacPath.EmptyKey
                elif key.Length < expected.BlockSize then
                    HmacPath.PaddedKey
                elif key.Length = expected.BlockSize then
                    HmacPath.WholeBlockKey
                else
                    HmacPath.HashedKey
            )

        let coverage =
            CoverageSample.check
                (Config.QuickThrowOnFailure.WithMaxTest 500)
                (Arb.fromGen (Gen.zip3 (genKey expected.BlockSize) genMessage genMessage))
                property

        for path in
            [
                HmacPath.EmptyKey
                HmacPath.PaddedKey
                HmacPath.WholeBlockKey
                HmacPath.HashedKey
            ] do
            coverage.Count path |> shouldBeGreaterThan 20
