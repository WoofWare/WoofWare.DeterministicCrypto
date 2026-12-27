namespace WoofWare.DeterministicCrypto

open System.Collections.Immutable

/// Cutting a message that comes in chunks into blocks.
[<RequireQualifiedAccess>]
module internal Blocks =
    /// Folds over the whole blocks of `pending` followed by `bytes`, and gives what is left after the last of them, which
    /// is what must be `pending` for the next chunk. `pending` must be shorter than a block.
    ///
    /// `folder` must not keep the block it is given, nor write to it.
    let fold
        (blockSize : int)
        (folder : 'state -> byte[] -> 'state)
        (initial : 'state)
        (pending : ImmutableArray<byte>)
        (bytes : ImmutableArray<byte>)
        : 'state * ImmutableArray<byte>
        =
        // The two lengths are never added, because the sum can overflow.
        let wanted = blockSize - pending.Length

        if bytes.Length < wanted then
            initial, pending.AddRange bytes
        else

        let block = Array.zeroCreate<byte> blockSize
        pending.CopyTo block
        bytes.CopyTo (0, block, pending.Length, wanted)
        let mutable state = folder initial block
        let mutable at = wanted

        while bytes.Length - at >= blockSize do
            bytes.CopyTo (at, block, 0, blockSize)
            state <- folder state block
            at <- at + blockSize

        state, bytes.Slice (at, bytes.Length - at)
