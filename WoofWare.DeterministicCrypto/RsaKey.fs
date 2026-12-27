namespace WoofWare.DeterministicCrypto

open System
open System.Collections.Immutable
open System.Numerics

/// The numbers of an RSA public key, or of what claims to be one. They can be any: `RsaPublicKey.ofNumbers` checks them.
type RsaPublicNumbers =
    {
        Modulus : BigInteger
        PublicExponent : BigInteger
    }

/// The numbers of an RSA private key with two primes, or of what claims to be one, named as PKCS#1 (RFC 8017) names them.
/// They can be any: `RsaPrivateKey.ofNumbers` checks them.
type RsaPrivateNumbers =
    {
        Public : RsaPublicNumbers
        /// `d`, the private exponent.
        Exponent : BigInteger
        P : BigInteger
        Q : BigInteger
        /// `d mod (p - 1)`.
        DP : BigInteger
        /// `d mod (q - 1)`.
        DQ : BigInteger
        /// `q^-1 mod p`.
        InverseQ : BigInteger
    }

/// What can be wrong with the numbers of a key.
[<RequireQualifiedAccess>]
type RsaKeyFault =
    /// A number is negative, the modulus is 0, or the private exponent is not below the modulus.
    | OutOfRange
    /// The public exponent is 1, or is even.
    | BadPublicExponent
    | ModulusIsNotProduct
    /// One of the primes is 1.
    | PrimeIsOne
    | ExponentsAreNotInverse
    | BadDP
    | BadDQ
    /// The primes have a common factor, so there is no `InverseQ`.
    | PrimesNotCoprime
    | BadInverseQ
    | PublicExponentNotBelowModulus
    | ModulusIsEven
    /// One of the primes is not prime.
    | PrimeIsComposite
    /// The modulus is a prime, or a power of one, and not a product of different primes.
    | ModulusIsPrimePower

/// A public key with none of the faults that can be seen without its primes: the modulus is odd, and is neither a prime nor
/// a power of one, and the exponent is odd, above 1 and below the modulus. It may still be a bad key, because whether the
/// primes are different, and whether the exponent has an inverse, cannot be seen without them.
type RsaPublicKey =
    private
        {
            PublicNumbers : RsaPublicNumbers
        }

/// A private key with two different odd primes, whose numbers all agree. The primes are as sure to be prime as the
/// Baillie–PSW test can make them: no composite number is known that passes it.
type RsaPrivateKey =
    private
        {
            PrivateNumbers : RsaPrivateNumbers
        }

/// The parts of a DER encoding that both kinds of key have.
module internal RsaKeyDer =
    /// The `AlgorithmIdentifier` for `rsaEncryption`, 1.2.840.113549.1.1.1, whose parameters are NULL.
    let algorithm : ImmutableArray<byte> =
        ImmutableArray.CreateRange (Convert.FromHexString "300D06092A864886F70D0101010500")

    /// The INTEGERs that make up the whole of the SEQUENCE that `bytes` starts with.
    let tryReadIntegers (bytes : ReadOnlyMemory<byte>) : BigInteger list option =
        let rec go (acc : BigInteger list) (rest : ReadOnlyMemory<byte>) : BigInteger list option =
            if rest.IsEmpty then
                Some (List.rev acc)
            else
                match Der.tryReadInteger rest with
                | Some (i, rest) -> go (i :: acc) rest
                | None -> None

        match Der.tryRead Der.SequenceTag bytes with
        | Some (contents, _) -> go [] contents
        | None -> None

    let refuseNegative (name : string) (numbers : BigInteger list) : unit =
        if numbers |> List.exists (fun i -> i.Sign < 0) then
            invalidArg name "none of the numbers of a key can be negative"

    /// `key`, if `write` gives `bytes` for it and none of `numbers` is negative.
    let ifWrittenAs
        (write : 'key -> ImmutableArray<byte>)
        (bytes : ImmutableArray<byte>)
        (numbers : BigInteger list)
        (key : 'key)
        : 'key option
        =
        if
            numbers |> List.forall (fun i -> i.Sign >= 0)
            && bytes.AsSpan().SequenceEqual((write key).AsSpan())
        then
            Some key
        else
            None

[<RequireQualifiedAccess>]
[<CompilationRepresentation(CompilationRepresentationFlags.ModuleSuffix)>]
module RsaPublicNumbers =
    /// The numbers as a `SubjectPublicKeyInfo` (RFC 5280) in DER. None can be negative.
    let toSubjectPublicKeyInfo (numbers : RsaPublicNumbers) : ImmutableArray<byte> =
        RsaKeyDer.refuseNegative (nameof numbers) [ numbers.Modulus ; numbers.PublicExponent ]

        Der.sequence
            [
                RsaKeyDer.algorithm
                Der.bitString (Der.sequence [ Der.integer numbers.Modulus ; Der.integer numbers.PublicExponent ])
            ]

    /// The numbers that `toSubjectPublicKeyInfo` writes as `bytes`. `None` if there are none, although other readers may
    /// accept other encodings.
    let tryOfSubjectPublicKeyInfo (bytes : ImmutableArray<byte>) : RsaPublicNumbers option =
        Argument.notDefault (nameof bytes) bytes

        Der.tryRead Der.SequenceTag (bytes.AsMemory ())
        |> Option.bind (fst >> Der.tryRead Der.SequenceTag)
        |> Option.bind (snd >> Der.tryRead Der.BitStringTag)
        // Past the count of unused bits.
        |> Option.bind (fun (bits, _) ->
            if bits.IsEmpty then
                None
            else
                RsaKeyDer.tryReadIntegers (bits.Slice 1)
        )
        |> Option.bind (fun numbers ->
            match numbers with
            | [ modulus ; exponent ] ->
                {
                    Modulus = modulus
                    PublicExponent = exponent
                }
                |> RsaKeyDer.ifWrittenAs toSubjectPublicKeyInfo bytes numbers
            | _ -> None
        )

[<RequireQualifiedAccess>]
[<CompilationRepresentation(CompilationRepresentationFlags.ModuleSuffix)>]
module RsaPrivateNumbers =
    /// The numbers as a PKCS#8 `PrivateKeyInfo` (RFC 5208) in DER, with no attributes. None can be negative.
    let toPkcs8 (numbers : RsaPrivateNumbers) : ImmutableArray<byte> =
        let integers =
            [
                // Both this and the outer structure have a version, and it is 0.
                BigInteger.Zero
                numbers.Public.Modulus
                numbers.Public.PublicExponent
                numbers.Exponent
                numbers.P
                numbers.Q
                numbers.DP
                numbers.DQ
                numbers.InverseQ
            ]

        RsaKeyDer.refuseNegative (nameof numbers) integers

        Der.sequence
            [
                Der.integer BigInteger.Zero
                RsaKeyDer.algorithm
                integers |> List.map Der.integer |> Der.sequence |> Der.value Der.OctetStringTag
            ]

    /// The numbers that `toPkcs8` writes as `bytes`. `None` if there are none, although other readers may accept other
    /// encodings.
    let tryOfPkcs8 (bytes : ImmutableArray<byte>) : RsaPrivateNumbers option =
        Argument.notDefault (nameof bytes) bytes

        Der.tryRead Der.SequenceTag (bytes.AsMemory ())
        |> Option.bind (fst >> Der.tryReadInteger)
        |> Option.bind (snd >> Der.tryRead Der.SequenceTag)
        |> Option.bind (snd >> Der.tryRead Der.OctetStringTag)
        |> Option.bind (fst >> RsaKeyDer.tryReadIntegers)
        |> Option.bind (fun numbers ->
            match numbers with
            | [ _ ; modulus ; publicExponent ; exponent ; p ; q ; dp ; dq ; inverseQ ] ->
                {
                    Public =
                        {
                            Modulus = modulus
                            PublicExponent = publicExponent
                        }
                    Exponent = exponent
                    P = p
                    Q = q
                    DP = dp
                    DQ = dq
                    InverseQ = inverseQ
                }
                |> RsaKeyDer.ifWrittenAs toPkcs8 bytes numbers
            | _ -> None
        )

[<RequireQualifiedAccess>]
[<CompilationRepresentation(CompilationRepresentationFlags.ModuleSuffix)>]
module RsaPublicKey =
    /// `OutOfRange` or `BadPublicExponent`, if the numbers have either fault.
    let internal rangeFault (numbers : RsaPublicNumbers) : RsaKeyFault option =
        if numbers.Modulus.Sign <= 0 || numbers.PublicExponent.Sign < 0 then
            Some RsaKeyFault.OutOfRange
        elif numbers.PublicExponent.IsOne || numbers.PublicExponent.IsEven then
            Some RsaKeyFault.BadPublicExponent
        else
            None

    /// `PublicExponentNotBelowModulus` or `ModulusIsEven`, if the numbers have either fault.
    let internal modulusFault (numbers : RsaPublicNumbers) : RsaKeyFault option =
        if numbers.PublicExponent >= numbers.Modulus then
            Some RsaKeyFault.PublicExponentNotBelowModulus
        elif numbers.Modulus.IsEven then
            Some RsaKeyFault.ModulusIsEven
        else
            None

    /// The key with these numbers, which can be any. The fault is the first that they have, in the order of
    /// `RsaKeyFault`.
    ///
    /// The only faults it looks for are `OutOfRange`, `BadPublicExponent`, `PublicExponentNotBelowModulus`,
    /// `ModulusIsEven` and `ModulusIsPrimePower`. A modulus of any length will do, however small, and so will one with
    /// small factors, so this is less than the partial validation of NIST SP 800-89. It takes much longer than a use of
    /// the key does.
    let ofNumbers (numbers : RsaPublicNumbers) : Result<RsaPublicKey, RsaKeyFault> =
        match rangeFault numbers |> Option.orElseWith (fun () -> modulusFault numbers) with
        | Some fault -> Error fault
        | None ->

        if Primality.isPrimePower numbers.Modulus then
            Error RsaKeyFault.ModulusIsPrimePower
        else
            Ok
                {
                    PublicNumbers = numbers
                }

    let numbers (key : RsaPublicKey) : RsaPublicNumbers = key.PublicNumbers

    /// The number of bits in the modulus.
    let bits (key : RsaPublicKey) : int =
        int<int64>(key.PublicNumbers.Modulus.GetBitLength ())

    /// The number of bytes in the modulus, which a signature or a ciphertext has too.
    let size (key : RsaPublicKey) : int = (bits key + 7) / 8

    /// `i^e mod n`, where the key's modulus is `n` and its public exponent `e`. `None` if `i` is not from 0 up to the
    /// modulus.
    let internal operation (key : RsaPublicKey) (i : BigInteger) : BigInteger option =
        let numbers = key.PublicNumbers

        if i.Sign < 0 || i >= numbers.Modulus then
            None
        else
            Some (BigInteger.ModPow (i, numbers.PublicExponent, numbers.Modulus))

[<RequireQualifiedAccess>]
[<CompilationRepresentation(CompilationRepresentationFlags.ModuleSuffix)>]
module RsaPrivateKey =
    /// The first fault from `ModulusIsNotProduct` to `BadInverseQ`, or `OutOfRange` if the private exponent is not below the
    /// modulus. The numbers must have no `RsaPublicKey.rangeFault`, and none can be negative.
    let private privateFault (numbers : RsaPrivateNumbers) : RsaKeyFault option =
        let modulus = numbers.Public.Modulus
        let p = numbers.P
        let q = numbers.Q

        if numbers.Exponent >= modulus then
            Some RsaKeyFault.OutOfRange
        elif p * q <> modulus then
            Some RsaKeyFault.ModulusIsNotProduct
        elif p.IsOne || q.IsOne then
            Some RsaKeyFault.PrimeIsOne
        else

        // Above 0 from here on, because the modulus is not 0 and neither prime is 1.
        let pLess1 = p - BigInteger.One
        let qLess1 = q - BigInteger.One

        let leastCommonMultiple =
            pLess1 / BigInteger.GreatestCommonDivisor (pLess1, qLess1) * qLess1

        if not (numbers.Exponent * numbers.Public.PublicExponent % leastCommonMultiple).IsOne then
            Some RsaKeyFault.ExponentsAreNotInverse
        elif numbers.Exponent % pLess1 <> numbers.DP then
            Some RsaKeyFault.BadDP
        elif numbers.Exponent % qLess1 <> numbers.DQ then
            Some RsaKeyFault.BadDQ
        elif not (BigInteger.GreatestCommonDivisor (p, q)).IsOne then
            Some RsaKeyFault.PrimesNotCoprime
        elif numbers.InverseQ >= p || not (numbers.InverseQ * q % p).IsOne then
            Some RsaKeyFault.BadInverseQ
        else
            None

    /// The key with these numbers, which can be any. The fault is the first that they have, in the order of
    /// `RsaKeyFault`; but the private exponent is not compared with the modulus until the public exponent has been looked
    /// at.
    let ofNumbers (numbers : RsaPrivateNumbers) : Result<RsaPrivateKey, RsaKeyFault> =
        let isNegative =
            [
                numbers.Exponent
                numbers.P
                numbers.Q
                numbers.DP
                numbers.DQ
                numbers.InverseQ
            ]
            |> List.exists (fun i -> i.Sign < 0)

        if isNegative then
            Error RsaKeyFault.OutOfRange
        else

        let fault =
            RsaPublicKey.rangeFault numbers.Public
            |> Option.orElseWith (fun () -> privateFault numbers)
            |> Option.orElseWith (fun () -> RsaPublicKey.modulusFault numbers.Public)

        match fault with
        | Some fault -> Error fault
        | None ->

        if Primality.isPrime numbers.P && Primality.isPrime numbers.Q then
            Ok
                {
                    PrivateNumbers = numbers
                }
        else
            Error RsaKeyFault.PrimeIsComposite

    let numbers (key : RsaPrivateKey) : RsaPrivateNumbers = key.PrivateNumbers

    let publicKey (key : RsaPrivateKey) : RsaPublicKey =
        // The modulus is a product of two different primes, so it is not a power of one.
        {
            PublicNumbers = key.PrivateNumbers.Public
        }

    /// `i^d mod n`, where the key's modulus is `n` and its private exponent `d`. `i` must be from 0 up to the modulus.
    let internal operation (key : RsaPrivateKey) (i : BigInteger) : BigInteger =
        let numbers = key.PrivateNumbers

        // By the Chinese remainder theorem, for speed.
        let p = BigInteger.ModPow (i, numbers.DP, numbers.P)
        let q = BigInteger.ModPow (i, numbers.DQ, numbers.Q)
        let difference = (p - q) * numbers.InverseQ % numbers.P

        let difference =
            if difference.Sign < 0 then
                difference + numbers.P
            else
                difference

        q + difference * numbers.Q
