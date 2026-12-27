namespace WoofWare.DeterministicCrypto

open System
open System.Collections.Immutable
open System.Numerics

/// The two numbers of an ECDSA signature.
type EcdsaSignature =
    {
        R : BigInteger
        S : BigInteger
    }

/// ECDSA (FIPS 186-5).
[<RequireQualifiedAccess>]
[<CompilationRepresentation(CompilationRepresentationFlags.ModuleSuffix)>]
module EcdsaSignature =
    /// `signature` as RFC 3279 has it: a DER SEQUENCE of its two INTEGERs.
    let toDer (signature : EcdsaSignature) : ImmutableArray<byte> =
        Der.sequence [ Der.integer signature.R ; Der.integer signature.S ]

    /// The signature that `bytes` encodes, whose numbers need not be in range. `None` for anything but DER.
    let ofDer (bytes : ImmutableArray<byte>) : EcdsaSignature option =
        Argument.notDefault (nameof bytes) bytes

        match Der.tryRead Der.SequenceTag (bytes.AsMemory ()) with
        | None -> None
        | Some (contents, _) ->

        match Der.tryReadInteger contents with
        | None -> None
        | Some (r, rest) ->

        match Der.tryReadInteger rest with
        | None -> None
        | Some (s, _) ->

        let signature =
            {
                R = r
                S = s
            }

        // This finds whatever `Der` reads and DER does not allow, and anything left over.
        if (toDer signature).AsSpan().SequenceEqual(bytes.AsSpan ()) then
            Some signature
        else
            None

    /// How many bytes `toDer` gives for the longest signature by a key on `curve`.
    let maxLength (curve : EcCurve) : int =
        let largest = EcCurve.order curve - BigInteger.One

        toDer
            {
                R = largest
                S = largest
            }
        |> _.Length

    /// Whether the numbers of `signature` are above 0 and below the curve's order, as those of every good one are.
    let isInRange (curve : EcCurve) (signature : EcdsaSignature) : bool =
        let isInRange (i : BigInteger) : bool = i.Sign > 0 && i < EcCurve.order curve
        isInRange signature.R && isInRange signature.S

    /// How many bytes at the start of a hash count towards a signature. The rest of a longer one make no difference.
    let hashLength (curve : EcCurve) : int =
        // The order has as many bits as a coordinate.
        (EcCurve.bits curve + 7) / 8

    /// The leftmost bits of `hash`, as many as the order of `curve` has.
    let private hashNumber (curve : EcCurve) (hash : ImmutableArray<byte>) : BigInteger =
        let length = min hash.Length (hashLength curve)

        RsaOctets.toInteger (hash.AsSpan(0, length).ToArray())
        >>> max 0 (8 * length - EcCurve.bits curve)

    let private inverse (curve : EcCurve) (i : BigInteger) : BigInteger =
        // The order is prime.
        let order = EcCurve.order curve
        BigInteger.ModPow (i, order - BigInteger 2, order)

    /// How many random bytes `tryNonce` wants.
    let internal nonceRandomLength : int = 64

    /// A nonce for signing `hash` with `key`: the leftmost bits, as many as the order of the curve has, of SHA-512
    /// digests of the two and of `random`. Of `hash`, only what counts towards a signature is used. `None` if that is
    /// not a private number of the curve, and other random bytes must be tried.
    let internal tryNonce
        (key : EcPrivateKey)
        (hash : ImmutableArray<byte>)
        (random : ImmutableArray<byte>)
        : EcPrivateKey option
        =
        if random.Length <> nonceRandomLength then
            invalidArg (nameof random) $"a nonce is made from %d{nonceRandomLength} random bytes, not %d{random.Length}"

        let curve = EcPrivateKey.curve key
        let bits = EcCurve.bits curve
        let length = (bits + 7) / 8

        let block (index : int) : byte[] =
            RsaOctets.digest
                DigestAlgorithm.Sha512
                [
                    [| byte<int> index |]
                    RsaOctets.ofInteger length (EcPrivateKey.number key)
                    RsaOctets.ofInteger length (hashNumber curve hash)
                    Seq.toArray random
                ]

        let bytes = Array.append (block 0) (block 1)

        let nonce =
            RsaOctets.toInteger (Array.truncate length bytes) >>> (8 * length - bits)

        match EcPrivateKey.ofNumber curve nonce with
        | Ok nonce -> Some nonce
        | Error _ -> None

    /// The signature of `hash` by `key`. `nonce` must be on the same curve, random, and used once. `None` if that
    /// nonce will not do, as almost none will not.
    let internal trySign
        (key : EcPrivateKey)
        (nonce : EcPrivateKey)
        (hash : ImmutableArray<byte>)
        : EcdsaSignature option
        =
        let curve = EcPrivateKey.curve key

        if EcPrivateKey.curve nonce <> curve then
            invalidArg (nameof nonce) $"the nonce is on %O{EcPrivateKey.curve nonce}, and the key is on %O{curve}"

        let order = EcCurve.order curve
        let r = fst (EcPublicKey.point (EcPrivateKey.publicKey nonce)) % order

        let hashAndKey = hashNumber curve hash + r * EcPrivateKey.number key
        let s = inverse curve (EcPrivateKey.number nonce) * hashAndKey % order

        if r.IsZero || s.IsZero then
            None
        else
            Some
                {
                    R = r
                    S = s
                }

    /// A signature of `hash` by `key`. The nonce is made with SHA-512 from the key, the hash and the bytes that `source`
    /// gives, so the same three always give the same signature. This is not one of the ways to make a nonce that
    /// FIPS 186-5 specifies.
    let sign
        (key : EcPrivateKey)
        (hash : ImmutableArray<byte>)
        (source : RandomSource<'state>)
        (state : 'state)
        : EcdsaSignature * 'state
        =
        Argument.notDefault (nameof hash) hash

        state
        |> RandomSource.untilSome (fun state ->
            let random, state = RandomSource.draw source nonceRandomLength state

            let signature =
                tryNonce key hash random |> Option.bind (fun nonce -> trySign key nonce hash)

            signature, state
        )

    /// Whether `signature` is one of `hash` by the private key of `key`.
    let verify (key : EcPublicKey) (hash : ImmutableArray<byte>) (signature : EcdsaSignature) : bool =
        Argument.notDefault (nameof hash) hash
        let curve = EcPublicKey.curve key

        if not (isInRange curve signature) then
            false
        else

        let order = EcCurve.order curve
        let w = inverse curve signature.S

        let point =
            EcCurve.add
                curve
                (EcCurve.multiply curve (hashNumber curve hash * w % order) (EcCurve.generator curve))
                (EcCurve.multiply curve (signature.R * w % order) (EcPoint.Affine (EcPublicKey.point key)))

        match point with
        | EcPoint.Infinity -> false
        | EcPoint.Affine (x, _) -> x % order = signature.R
