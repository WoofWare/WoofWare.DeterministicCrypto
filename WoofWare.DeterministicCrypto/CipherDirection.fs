namespace WoofWare.DeterministicCrypto

/// Which way a cipher runs.
[<RequireQualifiedAccess>]
type CipherDirection =
    | Encrypt
    | Decrypt
