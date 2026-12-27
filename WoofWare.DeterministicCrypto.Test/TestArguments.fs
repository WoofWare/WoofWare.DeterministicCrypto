namespace WoofWare.DeterministicCrypto.Test

open System
open System.Collections.Immutable
open System.Reflection
open FsUnitTyped
open NUnit.Framework
open WoofWare.DeterministicCrypto

/// What the public functions do with arguments that they do not take.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestArguments =

    let private absent : ImmutableArray<byte> =
        Unchecked.defaultof<ImmutableArray<byte>>

    let private bytes (length : int) : ImmutableArray<byte> =
        ImmutableArray.CreateRange (Array.init length byte)

    let private source : RandomSource<int> =
        fun length count ->
            ImmutableArray.CreateRange (Array.init length (fun i -> byte (i + 7 * count + 1))), count + 1

    let private sha256 : DigestAlgorithm = DigestAlgorithm.Sha256

    let private rsa : Lazy<RsaPrivateKey> =
        lazy
            (let source : RandomSource<int> =
                fun length count ->
                    let bytes, _ =
                        Shake.empty ShakeStrength.Bits256
                        |> Shake.update (ImmutableArray.CreateRange (BitConverter.GetBytes count))
                        |> Shake.output
                        |> Shake.read length

                    bytes, count + 1

             fst (RsaKeyGeneration.generate RsaKeyGenerationMethod.Traditional 1024 source 0))

    let private rsaPublic () : RsaPublicKey = RsaPrivateKey.publicKey (rsa.Force ())

    let private ec : EcPrivateKey = fst (EcPrivateKey.generate EcCurve.P256 source 0)

    let private signature : EcdsaSignature =
        fst (EcdsaSignature.sign ec (bytes 32) source 0)

    let private aead : AeadKey = AeadKey.expand AeadCipher.ChaCha20Poly1305 (bytes 32)

    let private message : AeadMessage =
        AeadMessage.create CipherDirection.Encrypt aead (bytes 12)

    let private aes : BlockCipher = BlockCipher.Aes AesKeySize.Aes128

    let private cbc (key : ImmutableArray<byte>) (iv : ImmutableArray<byte>) : BlockCipherState =
        BlockCipherState.create aes BlockCipherMode.Cbc CipherDirection.Encrypt key iv

    /// A function, its parameter, and a call in which nothing but that parameter is wrong.
    let private defaults : (string * string * (ImmutableArray<byte> -> obj)) list =
        [
            "Md5.update", "bytes", (fun b -> Md5.update b Md5.empty |> box)
            "Sha1.update", "bytes", (fun b -> Sha1.update b Sha1.empty |> box)
            "Sha256.update", "bytes", (fun b -> Sha256.update b Sha256.empty |> box)
            "Sha384.update", "bytes", (fun b -> Sha384.update b Sha384.empty |> box)
            "Sha512.update", "bytes", (fun b -> Sha512.update b Sha512.empty |> box)
            "Sha3.update", "bytes", (fun b -> Sha3.update b (Sha3.empty Sha3Size.Bits256) |> box)
            "Shake.update", "bytes", (fun b -> Shake.update b (Shake.empty ShakeStrength.Bits128) |> box)
            "DigestState.update", "bytes", (fun b -> DigestState.update b (DigestState.fresh sha256) |> box)
            "HmacState.create", "key", (fun b -> HmacState.create sha256 b |> box)
            "HmacState.update", "bytes", (fun b -> HmacState.update b (HmacState.create sha256 (bytes 1)) |> box)
            "Hkdf.extract", "salt", (fun b -> Hkdf.extract sha256 b (bytes 1) |> box)
            "Hkdf.extract", "key", (fun b -> Hkdf.extract sha256 (bytes 1) b |> box)
            "Hkdf.expand", "key", (fun b -> Hkdf.expand sha256 b (bytes 1) 0 |> box)
            "Hkdf.expand", "info", (fun b -> Hkdf.expand sha256 (bytes 32) b 0 |> box)
            "Pbkdf2.derive", "password", (fun b -> Pbkdf2.derive sha256 b (bytes 1) 1 0 |> box)
            "Pbkdf2.derive", "salt", (fun b -> Pbkdf2.derive sha256 (bytes 1) b 1 0 |> box)
            "Kbkdf.derive", "key", (fun b -> Kbkdf.derive sha256 b (bytes 1) (bytes 1) 0 |> box)
            "Kbkdf.derive", "label", (fun b -> Kbkdf.derive sha256 (bytes 1) b (bytes 1) 0 |> box)
            "Kbkdf.derive", "context", (fun b -> Kbkdf.derive sha256 (bytes 1) (bytes 1) b 0 |> box)
            "BlockCipherState.create", "key", (fun b -> cbc b (bytes 16) |> box)
            "BlockCipherState.create", "iv", (fun b -> cbc (bytes 16) b |> box)
            "BlockCipherState.restart", "iv", (fun b -> BlockCipherState.restart b (cbc (bytes 16) (bytes 16)) |> box)
            "BlockCipherState.update", "bytes", (fun b -> BlockCipherState.update b (cbc (bytes 16) (bytes 16)) |> box)
            "AeadKey.expand", "key", (fun b -> AeadKey.expand AeadCipher.ChaCha20Poly1305 b |> box)
            "AeadMessage.create", "nonce", (fun b -> AeadMessage.create CipherDirection.Encrypt aead b |> box)
            "AeadMessage.associate", "bytes", (fun b -> AeadMessage.associate b message |> box)
            "AeadMessage.update", "bytes", (fun b -> AeadMessage.update b message |> box)
            "AeadMessage.verify", "expected", (fun b -> AeadMessage.verify b message |> box)
            "EcdsaSignature.ofDer", "bytes", (fun b -> EcdsaSignature.ofDer b |> box)
            "EcdsaSignature.sign", "hash", (fun b -> EcdsaSignature.sign ec b source 0 |> box)
            "EcdsaSignature.verify",
            "hash",
            (fun b -> EcdsaSignature.verify (EcPrivateKey.publicKey ec) b signature |> box)
            "RsaPublicNumbers.tryOfSubjectPublicKeyInfo",
            "bytes",
            (fun b -> RsaPublicNumbers.tryOfSubjectPublicKeyInfo b |> box)
            "RsaPrivateNumbers.tryOfPkcs8", "bytes", (fun b -> RsaPrivateNumbers.tryOfPkcs8 b |> box)
            "RsaSignature.signPkcs1", "hash", (fun b -> RsaSignature.signPkcs1 sha256 b (rsa.Force ()) |> box)
            "RsaSignature.signPss", "hash", (fun b -> RsaSignature.signPss sha256 b (bytes 32) (rsa.Force ()) |> box)
            "RsaSignature.signPss", "salt", (fun b -> RsaSignature.signPss sha256 (bytes 32) b (rsa.Force ()) |> box)
            "RsaSignature.verify",
            "hash",
            (fun b ->
                RsaSignature.verify sha256 RsaSignatureScheme.Pkcs1 b (bytes 128) (rsaPublic ())
                |> box
            )
            "RsaSignature.verify",
            "signature",
            (fun b ->
                RsaSignature.verify sha256 RsaSignatureScheme.Pkcs1 (bytes 32) b (rsaPublic ())
                |> box
            )
            "RsaEncryption.encryptPkcs1",
            "message",
            (fun b -> RsaEncryption.encryptPkcs1 b (rsaPublic ()) source 0 |> box)
            "RsaEncryption.encryptOaep",
            "seed",
            (fun b -> RsaEncryption.encryptOaep sha256 b (bytes 1) (rsaPublic ()) |> box)
            "RsaEncryption.encryptOaep",
            "message",
            (fun b -> RsaEncryption.encryptOaep sha256 (bytes 32) b (rsaPublic ()) |> box)
            "RsaEncryption.decrypt",
            "ciphertext",
            (fun b -> RsaEncryption.decrypt RsaEncryptionScheme.Pkcs1 b (rsa.Force ()) |> box)
        ]

    let private cases : TestCaseData list =
        defaults
        |> List.map (fun (method, parameter, call) ->
            TestCaseData(parameter, call).SetArgDisplayNames $"%s{method}, %s{parameter}"
        )

    [<TestCaseSource(nameof cases)>]
    let ``a default array is refused by the name of the parameter``
        (parameter : string)
        (call : ImmutableArray<byte> -> obj)
        : unit
        =
        let exn = Assert.Throws<ArgumentException>(fun () -> call absent |> ignore<obj>)
        exn.ParamName |> shouldEqual parameter

    /// As `defaults`, for the other things that a parameter can be refused for.
    let private refusals : (string * string * (unit -> obj)) list =
        let negative : RsaPublicNumbers =
            {
                Modulus = -1I
                PublicExponent = 3I
            }

        let noBytes : RandomSource<int> = fun _ count -> ImmutableArray<byte>.Empty, count

        [
            "BlockCipherState.create", "key", (fun () -> cbc (bytes 17) (bytes 16) |> box)
            "BlockCipherState.create", "iv", (fun () -> cbc (bytes 16) (bytes 17) |> box)
            "BlockCipherState.restart",
            "iv",
            (fun () -> BlockCipherState.restart (bytes 17) (cbc (bytes 16) (bytes 16)) |> box)
            "AeadKey.expand", "key", (fun () -> AeadKey.expand AeadCipher.ChaCha20Poly1305 (bytes 31) |> box)
            "AeadMessage.create", "nonce", (fun () -> AeadMessage.create CipherDirection.Encrypt aead (bytes 13) |> box)
            "AeadMessage.create",
            "nonce",
            (fun () ->
                AeadMessage.create
                    CipherDirection.Encrypt
                    (AeadKey.expand (AeadCipher.AesGcm AesKeySize.Aes128) (bytes 16))
                    (bytes 13)
                |> box
            )
            "AeadMessage.associate",
            "message",
            (fun () ->
                AeadMessage.associate (bytes 1) (snd (AeadMessage.update (bytes 1) message))
                |> box
            )
            "Hkdf.expand", "key", (fun () -> Hkdf.expand sha256 (bytes 31) (bytes 1) 1 |> box)
            "Hkdf.expand", "length", (fun () -> Hkdf.expand sha256 (bytes 32) (bytes 1) (255 * 32 + 1) |> box)
            "Pbkdf2.derive", "iterations", (fun () -> Pbkdf2.derive sha256 (bytes 1) (bytes 1) 0 1 |> box)
            "Pbkdf2.derive", "length", (fun () -> Pbkdf2.derive sha256 (bytes 1) (bytes 1) 1 -1 |> box)
            "Pbkdf2.blockCount", "length", (fun () -> Pbkdf2.blockCount sha256 -1 |> box)
            "Kbkdf.derive", "length", (fun () -> Kbkdf.derive sha256 (bytes 1) (bytes 1) (bytes 1) -1 |> box)
            "Shake.read", "length", (fun () -> Shake.read -1 (Shake.output (Shake.empty ShakeStrength.Bits128)) |> box)
            "RsaPublicNumbers.toSubjectPublicKeyInfo",
            "numbers",
            (fun () -> RsaPublicNumbers.toSubjectPublicKeyInfo negative |> box)
            "RsaPrivateNumbers.toPkcs8",
            "numbers",
            (fun () ->
                { RsaPrivateKey.numbers (rsa.Force ()) with
                    Public = negative
                }
                |> RsaPrivateNumbers.toPkcs8
                |> box
            )
            "RsaSignature.signPss",
            "salt",
            (fun () -> RsaSignature.signPss sha256 (bytes 32) (bytes 31) (rsa.Force ()) |> box)
            "RsaEncryption.encryptOaep",
            "seed",
            (fun () -> RsaEncryption.encryptOaep sha256 (bytes 31) (bytes 1) (rsaPublic ()) |> box)
            "RsaEncryption.encryptPkcs1",
            "source",
            (fun () -> RsaEncryption.encryptPkcs1 (bytes 1) (rsaPublic ()) noBytes 0 |> box)
            "RsaKeyGeneration.generate",
            "bits",
            (fun () -> RsaKeyGeneration.generate RsaKeyGenerationMethod.Traditional 511 source 0 |> box)
            "RsaKeyGeneration.generate",
            "source",
            (fun () ->
                RsaKeyGeneration.generate RsaKeyGenerationMethod.Traditional 512 noBytes 0
                |> box
            )
            "EcPrivateKey.generate", "source", (fun () -> EcPrivateKey.generate EcCurve.P256 noBytes 0 |> box)
            "EcdsaSignature.sign", "source", (fun () -> EcdsaSignature.sign ec (bytes 32) noBytes 0 |> box)
        ]

    let private refusalCases : TestCaseData list =
        refusals
        |> List.mapi (fun i (method, parameter, call) ->
            TestCaseData(method, parameter, call).SetArgDisplayNames $"%s{method}, %s{parameter}, %d{i}"
        )

    let private publicParameters : (string * ParameterInfo) list =
        [
            for t in typeof<DigestAlgorithm>.Assembly.GetExportedTypes() do
                for method in t.GetMethods (BindingFlags.Public ||| BindingFlags.Static) do
                    for parameter in method.GetParameters () do
                        let name =
                            if t.Name.EndsWith ("Module", StringComparison.Ordinal) then
                                t.Name.Substring (0, t.Name.Length - "Module".Length)
                            else
                                t.Name

                        $"%s{name}.%s{method.Name}", parameter
        ]

    [<TestCaseSource(nameof refusalCases)>]
    let ``what is refused is named as the caller knows it``
        (method : string)
        (parameter : string)
        (call : unit -> obj)
        : unit
        =
        publicParameters
        |> List.exists (fun (m, p) -> m = method && p.Name = parameter)
        |> shouldEqual true

        let exn = Assert.Throws<ArgumentException>(fun () -> call () |> ignore<obj>)

        exn.ParamName |> shouldEqual parameter

    [<Test>]
    let ``every public parameter that is an array is in the list`` () : unit =
        let parameters =
            publicParameters
            |> List.filter (fun (_, parameter) -> parameter.ParameterType = typeof<ImmutableArray<byte>>)
            |> List.map (fun (method, parameter) -> method, parameter.Name)

        let listed = defaults |> List.map (fun (method, parameter, _) -> method, parameter)
        parameters |> List.length |> shouldBeGreaterThan 30
        List.sort parameters |> shouldEqual (List.sort listed)

    /// What is wrong with the seed does not depend on the message.
    [<Test>]
    let ``OAEP refuses a seed of another length, whatever the message`` () : unit =
        for length in [ 0 ; 31 ; 33 ] do
            for message in [ 0 ; 1 ; 62 ; 63 ; 1000 ] do
                let exn =
                    Assert.Throws<ArgumentException>(fun () ->
                        RsaEncryption.encryptOaep sha256 (bytes length) (bytes message) (rsaPublic ())
                        |> ignore<ImmutableArray<byte> option>
                    )

                exn.ParamName |> shouldEqual "seed"

        (RsaEncryption.encryptOaep sha256 (bytes 32) (bytes 62) (rsaPublic ())).IsSome
        |> shouldEqual true

        (RsaEncryption.encryptOaep sha256 (bytes 32) (bytes 63) (rsaPublic ())).IsNone
        |> shouldEqual true

    [<Test>]
    let ``output that no array can hold is refused`` () : unit =
        let output = Shake.output (Shake.empty ShakeStrength.Bits128)

        for length in [ Int32.MinValue ; -1 ; Array.MaxLength + 1 ; Int32.MaxValue ] do
            for f in
                [
                    (fun () -> Shake.read length output |> ignore<ImmutableArray<byte> * ShakeOutput>)
                    (fun () ->
                        Pbkdf2.derive sha256 (bytes 1) (bytes 1) 1 length
                        |> ignore<ImmutableArray<byte>>
                    )
                    (fun () -> Hkdf.expand sha256 (bytes 32) (bytes 1) length |> ignore<ImmutableArray<byte>>)
                    (fun () ->
                        Kbkdf.derive sha256 (bytes 1) (bytes 1) (bytes 1) length
                        |> ignore<ImmutableArray<byte>>
                    )
                ] do
                let exn = Assert.Throws<ArgumentException>(fun () -> f ())
                exn.ParamName |> shouldEqual "length"
