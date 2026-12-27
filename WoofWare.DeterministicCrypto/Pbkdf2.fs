namespace WoofWare.DeterministicCrypto

open System
open System.Buffers.Binary
open System.Collections.Immutable

/// PBKDF2 (RFC 8018, section 5.2), with HMAC as its pseudorandom function.
[<RequireQualifiedAccess>]
module Pbkdf2 =
    /// How many blocks of the digest's size a key of `length` bytes takes, the last of them perhaps cut
    /// short. `length` must not be negative.
    let blockCount (algorithm : DigestAlgorithm) (length : int) : int =
        if length < 0 then
            invalidArg (nameof length) $"a key cannot be %d{length} bytes long"

        let blockSize = DigestAlgorithm.digestSize algorithm
        // Not `(length + blockSize - 1) / blockSize`, which overflows for a length near `Int32.MaxValue`.
        length / blockSize + (if length % blockSize = 0 then 0 else 1)

    /// A key of `length` bytes. `iterations` must be positive, and `length` one that an array can have.
    let derive
        (algorithm : DigestAlgorithm)
        (password : ImmutableArray<byte>)
        (salt : ImmutableArray<byte>)
        (iterations : int)
        (length : int)
        : ImmutableArray<byte>
        =
        Argument.notDefault (nameof password) password
        Argument.notDefault (nameof salt) salt
        Argument.arrayLength (nameof length) length

        if iterations <= 0 then
            invalidArg (nameof iterations) $"PBKDF2 needs a positive number of iterations, not %d{iterations}"

        let blockCount = blockCount algorithm length
        let keyed = HmacState.create algorithm password
        let salted = HmacState.update salt keyed
        let blockSize = DigestAlgorithm.digestSize algorithm
        let key = Array.zeroCreate<byte> length

        // Block `index`, counting from 1, is the exclusive-or of a chain of MACs: the first is of the
        // salt and the index, and each later one is of the one before. The last block is cut short.
        for index = 1 to blockCount do
            let encodedIndex = Array.zeroCreate<byte> 4
            BinaryPrimitives.WriteInt32BigEndian (Span<byte> encodedIndex, index)

            let mutable link =
                HmacState.update (ImmutableArray.CreateRange encodedIndex) salted
                |> HmacState.mac

            let block = Array.zeroCreate<byte> blockSize
            link.CopyTo block

            for _ = 2 to iterations do
                link <- HmacState.update link keyed |> HmacState.mac

                for i = 0 to blockSize - 1 do
                    block.[i] <- block.[i] ^^^ link.[i]

            let start = (index - 1) * blockSize
            Array.blit block 0 key start (min blockSize (length - start))

        ImmutableArray.CreateRange key
