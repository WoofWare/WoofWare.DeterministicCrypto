namespace WoofWare.DeterministicCrypto

open System.Collections.Immutable

/// A block cipher, with the length of its key.
[<RequireQualifiedAccess>]
type BlockCipher =
    | Aes of AesKeySize
    /// Triple DES (FIPS 46-3) under three DES keys.
    | TripleDes

    override this.ToString () =
        match this with
        | BlockCipher.Aes size -> string<AesKeySize> size
        | BlockCipher.TripleDes -> "3DES"

/// The modes of operation that make a cipher out of a block cipher without authenticating anything
/// (NIST SP 800-38A).
[<RequireQualifiedAccess>]
type BlockCipherMode =
    | Ecb
    | Cbc
    /// Cipher feedback, a byte at a time.
    | Cfb8
    /// Cipher feedback, a whole block at a time: AES's CFB128, and triple DES's CFB64.
    | CfbBlock

    override this.ToString () =
        match this with
        | BlockCipherMode.Ecb -> "ECB"
        | BlockCipherMode.Cbc -> "CBC"
        | BlockCipherMode.Cfb8 -> "CFB8"
        | BlockCipherMode.CfbBlock -> "CFB"

[<RequireQualifiedAccess>]
[<CompilationRepresentation(CompilationRepresentationFlags.ModuleSuffix)>]
module BlockCipher =
    /// Bytes in a key.
    let keySize (cipher : BlockCipher) : int =
        match cipher with
        | BlockCipher.Aes size -> AesKeySize.bytes size
        | BlockCipher.TripleDes -> TripleDesBlockCipher.KeySize

    /// Bytes in a block.
    let blockSize (cipher : BlockCipher) : int =
        match cipher with
        | BlockCipher.Aes _ -> AesBlockCipher.BlockSize
        | BlockCipher.TripleDes -> TripleDesBlockCipher.BlockSize

    /// The length in bytes of the initialisation vector that `mode` takes over this cipher, which is 0
    /// for a mode that takes none.
    let ivLength (mode : BlockCipherMode) (cipher : BlockCipher) : int =
        match mode with
        | BlockCipherMode.Ecb -> 0
        | BlockCipherMode.Cbc
        | BlockCipherMode.Cfb8
        | BlockCipherMode.CfbBlock -> blockSize cipher

/// A block cipher's key, prepared for use.
[<RequireQualifiedAccess>]
[<StructuralEquality ; NoComparison>]
type private BlockCipherKey =
    | Aes of AesKey
    | TripleDes of TripleDesKey

[<RequireQualifiedAccess>]
[<CompilationRepresentation(CompilationRepresentationFlags.ModuleSuffix)>]
module private BlockCipherKey =
    let expand (cipher : BlockCipher) (key : ImmutableArray<byte>) : BlockCipherKey =
        Argument.notDefault (nameof key) key
        let expected = BlockCipher.keySize cipher

        if key.Length <> expected then
            invalidArg (nameof key) $"the key for %O{cipher} is %d{expected} bytes, not %d{key.Length}"

        match cipher with
        | BlockCipher.Aes _ -> BlockCipherKey.Aes (AesBlockCipher.expandKey key)
        | BlockCipher.TripleDes -> BlockCipherKey.TripleDes (TripleDesBlockCipher.expandKey key)

    let encryptBlock (key : BlockCipherKey) (block : byte[]) : byte[] =
        match key with
        | BlockCipherKey.Aes key -> AesBlockCipher.encryptBlock key block
        | BlockCipherKey.TripleDes key -> TripleDesBlockCipher.encryptBlock key block

    let decryptBlock (key : BlockCipherKey) (block : byte[]) : byte[] =
        match key with
        | BlockCipherKey.Aes key -> AesBlockCipher.decryptBlock key block
        | BlockCipherKey.TripleDes key -> TripleDesBlockCipher.decryptBlock key block

/// What a mode of operation (NIST SP 800-38A) carries from one byte or block to the next.
[<RequireQualifiedAccess>]
[<StructuralEquality ; NoComparison>]
type private BlockCipherChain =
    | Ecb
    /// The previous block of ciphertext.
    | Cbc of ImmutableArray<byte>
    /// The previous block's length of ciphertext.
    | Cfb8 of ImmutableArray<byte>
    /// The first `used` bytes are ciphertext, and the rest is keystream still to be used.
    | CfbBlock of register : ImmutableArray<byte> * used : int

/// A running computation of a block cipher in some mode, without padding: the key, the direction, and
/// how far it has got.
[<StructuralEquality ; NoComparison>]
type BlockCipherState =
    private
        {
            Cipher : BlockCipher
            Key : BlockCipherKey
            Direction : CipherDirection
            Chain : BlockCipherChain
            /// Input since the last whole block, for the modes that work by the block: always fewer
            /// bytes than one.
            Pending : ImmutableArray<byte>
        }

[<RequireQualifiedAccess>]
module BlockCipherState =
    let private initialChain
        (cipher : BlockCipher)
        (mode : BlockCipherMode)
        (iv : ImmutableArray<byte>)
        : BlockCipherChain
        =
        Argument.notDefault (nameof iv) iv
        let expected = BlockCipher.ivLength mode cipher

        if iv.Length <> expected then
            invalidArg
                (nameof iv)
                $"the initialisation vector for %O{cipher}-%O{mode} is %d{expected} bytes, not %d{iv.Length}"

        match mode with
        | BlockCipherMode.Ecb -> BlockCipherChain.Ecb
        | BlockCipherMode.Cbc -> BlockCipherChain.Cbc iv
        | BlockCipherMode.Cfb8 -> BlockCipherChain.Cfb8 iv
        | BlockCipherMode.CfbBlock -> BlockCipherChain.CfbBlock (iv, iv.Length)

    /// A computation that has been fed nothing. `key` must be as long as `BlockCipher.keySize`, and `iv`
    /// as long as `BlockCipher.ivLength`.
    let create
        (cipher : BlockCipher)
        (mode : BlockCipherMode)
        (direction : CipherDirection)
        (key : ImmutableArray<byte>)
        (iv : ImmutableArray<byte>)
        : BlockCipherState
        =
        {
            Cipher = cipher
            Key = BlockCipherKey.expand cipher key
            Direction = direction
            Chain = initialChain cipher mode iv
            Pending = ImmutableArray<byte>.Empty
        }

    let cipher (state : BlockCipherState) : BlockCipher = state.Cipher

    let mode (state : BlockCipherState) : BlockCipherMode =
        match state.Chain with
        | BlockCipherChain.Ecb -> BlockCipherMode.Ecb
        | BlockCipherChain.Cbc _ -> BlockCipherMode.Cbc
        | BlockCipherChain.Cfb8 _ -> BlockCipherMode.Cfb8
        | BlockCipherChain.CfbBlock _ -> BlockCipherMode.CfbBlock

    /// The same cipher, key, mode and direction, fed nothing, from a new initialisation vector.
    let restart (iv : ImmutableArray<byte>) (state : BlockCipherState) : BlockCipherState =
        { state with
            Chain = initialChain state.Cipher (mode state) iv
            Pending = ImmutableArray<byte>.Empty
        }

    let private xor (left : byte[]) (right : byte[]) : byte[] = Array.map2 (^^^) left right

    /// Runs `step` over each whole block of the pending bytes and `bytes`, threading the previous
    /// block of ciphertext through it. `step` must not keep the block it is given.
    let private byBlock
        (blockSize : int)
        (step : byte[] -> byte[] -> struct (byte[] * byte[]))
        (initial : byte[])
        (bytes : ImmutableArray<byte>)
        (pending : ImmutableArray<byte>)
        : ImmutableArray<byte> * byte[] * ImmutableArray<byte>
        =
        let total = int64 pending.Length + int64 bytes.Length
        let whole = total - total % int64 blockSize

        if whole > int64 System.Array.MaxLength then
            invalidArg
                (nameof bytes)
                $"with the %d{pending.Length} bytes held back, this input would give %d{whole} bytes, more than an array holds"

        let output = Array.zeroCreate<byte>(int whole)

        let run (struct (previous : byte[], at : int)) (block : byte[]) : struct (byte[] * int) =
            let struct (result, next) = step previous block
            Array.blit result 0 output at blockSize
            struct (next, at + blockSize)

        let struct (previous, _), pending =
            Blocks.fold blockSize run (struct (initial, 0)) pending bytes

        ImmutableArray.CreateRange output, previous, pending

    /// Feed `bytes`, in any chunking, and the output they allow. The modes that work by the block give
    /// output only for whole blocks, holding back what is left; the CFB modes give a byte for a byte. The output has to
    /// fit in one array, which matters only if some input is held back and `bytes` is as long as an array can be.
    let update (bytes : ImmutableArray<byte>) (state : BlockCipherState) : ImmutableArray<byte> * BlockCipherState =
        Argument.notDefault (nameof bytes) bytes
        let blockSize = BlockCipher.blockSize state.Cipher

        match state.Chain with
        | BlockCipherChain.Ecb ->
            let run =
                match state.Direction with
                | CipherDirection.Encrypt -> BlockCipherKey.encryptBlock state.Key
                | CipherDirection.Decrypt -> BlockCipherKey.decryptBlock state.Key

            let output, _, pending =
                byBlock blockSize (fun previous block -> struct (run block, previous)) Array.empty bytes state.Pending

            output,
            { state with
                Pending = pending
            }
        | BlockCipherChain.Cbc previous ->
            let step (previous : byte[]) (block : byte[]) : struct (byte[] * byte[]) =
                match state.Direction with
                | CipherDirection.Encrypt ->
                    let ciphertext = BlockCipherKey.encryptBlock state.Key (xor block previous)
                    struct (ciphertext, ciphertext)
                | CipherDirection.Decrypt ->
                    struct (xor (BlockCipherKey.decryptBlock state.Key block) previous, Array.copy block)

            let output, previous, pending =
                byBlock blockSize step (Seq.toArray previous) bytes state.Pending

            output,
            { state with
                Chain = BlockCipherChain.Cbc (ImmutableArray.CreateRange previous)
                Pending = pending
            }
        | BlockCipherChain.Cfb8 register ->
            let register = Seq.toArray register
            let output = Array.zeroCreate<byte> bytes.Length

            for i = 0 to bytes.Length - 1 do
                output.[i] <- bytes.[i] ^^^ (BlockCipherKey.encryptBlock state.Key register).[0]
                Array.blit register 1 register 0 (register.Length - 1)

                register.[register.Length - 1] <-
                    match state.Direction with
                    | CipherDirection.Encrypt -> output.[i]
                    | CipherDirection.Decrypt -> bytes.[i]

            ImmutableArray.CreateRange output,
            { state with
                Chain = BlockCipherChain.Cfb8 (ImmutableArray.CreateRange register)
            }
        | BlockCipherChain.CfbBlock (register, used) ->
            let mutable register = Seq.toArray register
            let mutable used = used
            let output = Array.zeroCreate<byte> bytes.Length

            for i = 0 to bytes.Length - 1 do
                if used = blockSize then
                    register <- BlockCipherKey.encryptBlock state.Key register
                    used <- 0

                output.[i] <- bytes.[i] ^^^ register.[used]

                register.[used] <-
                    match state.Direction with
                    | CipherDirection.Encrypt -> output.[i]
                    | CipherDirection.Decrypt -> bytes.[i]

                used <- used + 1

            ImmutableArray.CreateRange output,
            { state with
                Chain = BlockCipherChain.CfbBlock (ImmutableArray.CreateRange register, used)
            }

    /// How many bytes of input have been held back because they do not make up a block. 0 for the CFB modes, which hold
    /// nothing back.
    let heldBack (state : BlockCipherState) : int = state.Pending.Length

    /// Whether the input so far ends on a boundary at which the mode can stop without padding: after a whole block, or in
    /// `Cfb8` after any byte.
    let isComplete (state : BlockCipherState) : bool =
        match state.Chain with
        | BlockCipherChain.Ecb
        | BlockCipherChain.Cbc _ -> heldBack state = 0
        | BlockCipherChain.Cfb8 _ -> true
        | BlockCipherChain.CfbBlock (_, used) -> used = BlockCipher.blockSize state.Cipher
