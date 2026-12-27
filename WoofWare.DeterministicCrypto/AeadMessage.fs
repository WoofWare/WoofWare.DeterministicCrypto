namespace WoofWare.DeterministicCrypto

open System
open System.Collections.Immutable

/// A cipher that authenticates as well as encrypts, and that can authenticate associated data beside its
/// text (RFC 5116).
[<RequireQualifiedAccess>]
type AeadCipher =
    /// AES in Galois/Counter Mode (NIST SP 800-38D).
    | AesGcm of AesKeySize
    /// RFC 8439.
    | ChaCha20Poly1305

    override this.ToString () =
        match this with
        | AeadCipher.AesGcm size -> $"%O{size}-GCM"
        | AeadCipher.ChaCha20Poly1305 -> "ChaCha20-Poly1305"

[<RequireQualifiedAccess>]
[<CompilationRepresentation(CompilationRepresentationFlags.ModuleSuffix)>]
module AeadCipher =
    /// Bytes in a key.
    let keySize (cipher : AeadCipher) : int =
        match cipher with
        | AeadCipher.AesGcm size -> AesKeySize.bytes size
        | AeadCipher.ChaCha20Poly1305 -> ChaCha20Poly1305State.KeySize

    /// Bytes in a nonce, for every cipher here.
    [<Literal>]
    let NonceSize = 12

    /// Bytes in a whole tag, for every cipher here. SP 800-38D lets AES-GCM's be truncated to some lengths, and
    /// RFC 8439 forbids truncating ChaCha20-Poly1305's.
    [<Literal>]
    let TagSize = 16

/// A key for an `AeadCipher`, prepared for use.
[<RequireQualifiedAccess>]
[<StructuralEquality ; NoComparison>]
type AeadKey =
    private
    | AesGcm of AesKey
    | ChaCha20Poly1305 of ChaCha20Poly1305Key

[<RequireQualifiedAccess>]
[<CompilationRepresentation(CompilationRepresentationFlags.ModuleSuffix)>]
module AeadKey =
    /// `key` must be as long as `AeadCipher.keySize`.
    let expand (cipher : AeadCipher) (key : ImmutableArray<byte>) : AeadKey =
        Argument.notDefault (nameof key) key
        let expected = AeadCipher.keySize cipher

        if key.Length <> expected then
            invalidArg (nameof key) $"the key for %O{cipher} is %d{expected} bytes, not %d{key.Length}"

        match cipher with
        | AeadCipher.AesGcm _ -> AeadKey.AesGcm (AesBlockCipher.expandKey key)
        | AeadCipher.ChaCha20Poly1305 -> AeadKey.ChaCha20Poly1305 (ChaCha20Poly1305State.expandKey key)

/// A running computation of an `AeadCipher` under one nonce: the associated data is fed first, then the
/// text.
[<RequireQualifiedAccess>]
[<StructuralEquality ; NoComparison>]
type AeadMessage =
    private
    | AesGcm of AesGcmState
    | ChaCha20Poly1305 of ChaCha20Poly1305State

[<RequireQualifiedAccess>]
[<CompilationRepresentation(CompilationRepresentationFlags.ModuleSuffix)>]
module AeadMessage =
    /// A computation that has been fed nothing. `nonce` must be `AeadCipher.NonceSize` bytes.
    let create (direction : CipherDirection) (key : AeadKey) (nonce : ImmutableArray<byte>) : AeadMessage =
        match key with
        | AeadKey.AesGcm key -> AeadMessage.AesGcm (AesGcmState.create direction key nonce)
        | AeadKey.ChaCha20Poly1305 key ->
            AeadMessage.ChaCha20Poly1305 (ChaCha20Poly1305State.create direction key nonce)

    let key (message : AeadMessage) : AeadKey =
        match message with
        | AeadMessage.AesGcm state -> AeadKey.AesGcm (AesGcmState.key state)
        | AeadMessage.ChaCha20Poly1305 state -> AeadKey.ChaCha20Poly1305 (ChaCha20Poly1305State.key state)

    let direction (message : AeadMessage) : CipherDirection =
        match message with
        | AeadMessage.AesGcm state -> AesGcmState.direction state
        | AeadMessage.ChaCha20Poly1305 state -> ChaCha20Poly1305State.direction state

    /// Whether any text has been fed, after which there can be no more associated data.
    let hasText (message : AeadMessage) : bool =
        match message with
        | AeadMessage.AesGcm state -> AesGcmState.hasText state
        | AeadMessage.ChaCha20Poly1305 state -> ChaCha20Poly1305State.hasText state

    /// Feed associated data, in any chunking. Must precede the text.
    let associate (bytes : ImmutableArray<byte>) (message : AeadMessage) : AeadMessage =
        match message with
        | AeadMessage.AesGcm state -> AeadMessage.AesGcm (AesGcmState.associate bytes state)
        | AeadMessage.ChaCha20Poly1305 state ->
            AeadMessage.ChaCha20Poly1305 (ChaCha20Poly1305State.associate bytes state)

    /// Feed text, in any chunking, and the output for it, which is as long.
    ///
    /// When decrypting, the output is given before anything has been authenticated. Until the whole message has been
    /// fed and `verify` has accepted its tag, it may be whatever a forger likes, and must not be acted on.
    let update (bytes : ImmutableArray<byte>) (message : AeadMessage) : ImmutableArray<byte> * AeadMessage =
        match message with
        | AeadMessage.AesGcm state ->
            let output, state = AesGcmState.update bytes state
            output, AeadMessage.AesGcm state
        | AeadMessage.ChaCha20Poly1305 state ->
            let output, state = ChaCha20Poly1305State.update bytes state
            output, AeadMessage.ChaCha20Poly1305 state

    /// The whole tag for everything fed so far, in either direction. When decrypting, this is the tag that the message
    /// ought to have, and says nothing of the one it came with: that is for `verify`.
    let tag (message : AeadMessage) : ImmutableArray<byte> =
        match message with
        | AeadMessage.AesGcm state -> AesGcmState.tag state
        | AeadMessage.ChaCha20Poly1305 state -> ChaCha20Poly1305State.tag state

    /// Whether `expected`, which came with the message, is the whole tag for everything fed so far. If it is not, the
    /// message was altered or was made under another key or nonce, and neither its text nor its associated data can be
    /// trusted.
    let verify (expected : ImmutableArray<byte>) (message : AeadMessage) : bool =
        Argument.notDefault (nameof expected) expected
        expected.AsSpan().SequenceEqual((tag message).AsSpan())
