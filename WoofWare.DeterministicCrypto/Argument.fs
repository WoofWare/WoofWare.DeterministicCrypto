namespace WoofWare.DeterministicCrypto

open System
open System.Collections.Immutable

/// Checks that many public functions make of their arguments.
[<RequireQualifiedAccess>]
module internal Argument =
    /// Refuses a default `ImmutableArray` as the argument for the parameter `name`.
    let notDefault (name : string) (bytes : ImmutableArray<byte>) : unit =
        if bytes.IsDefault then
            invalidArg name "a default ImmutableArray is not an array: for no bytes, pass ImmutableArray.Empty"

    /// Refuses `length`, the argument for the parameter `name`, if no array has that many bytes.
    let arrayLength (name : string) (length : int) : unit =
        if length < 0 || length > Array.MaxLength then
            invalidArg name $"an array holds from 0 to %d{Array.MaxLength} bytes, not %d{length}"
