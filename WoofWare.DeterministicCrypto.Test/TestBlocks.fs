namespace WoofWare.DeterministicCrypto.Test

open System
open System.Collections.Immutable
open System.Runtime.InteropServices
open FsCheck
open FsCheck.FSharp
open FsUnitTyped
open NUnit.Framework
open WoofWare.DeterministicCrypto

[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestBlocks =

    [<Test>]
    let ``the blocks are those of the whole message`` () : unit =
        let gen =
            gen {
                let! blockSize = Gen.choose (1, 20)
                let! pending = Gen.choose (0, blockSize - 1)

                let! bytes =
                    Gen.frequency [ 3, Gen.choose (0, 100) ; 1, Gen.choose (0, 3) |> Gen.map ((*) blockSize) ]

                return blockSize, pending, bytes
            }

        let property (blockSize : int, pending : int, bytes : int) : unit =
            let message = Array.init (pending + bytes) byte
            let first, second = Array.splitAt pending message

            let blocks, rest =
                Blocks.fold
                    blockSize
                    (fun blocks block -> List.ofArray block :: blocks)
                    []
                    (ImmutableArray.CreateRange first)
                    (ImmutableArray.CreateRange second)

            let whole, partial =
                message
                |> List.ofArray
                |> List.chunkBySize blockSize
                |> List.partition (fun block -> block.Length = blockSize)

            List.rev blocks |> shouldEqual whole
            List.ofSeq rest |> shouldEqual (List.concat partial)

        Check.One (Config.QuickThrowOnFailure.WithMaxTest 1000, Prop.forAll (Arb.fromGen gen) property)

    /// The two lengths add up to more than an `int` holds.
    [<Test>]
    [<NonParallelizable>]
    let ``a chunk can be as long as an array can be`` () : unit =
        let bytes =
            Array.zeroCreate<byte> Array.MaxLength
            |> ImmutableCollectionsMarshal.AsImmutableArray

        let pending = ImmutableArray.CreateRange (Array.create 127 1uy)
        let total = int64 bytes.Length + 127L

        let count, rest =
            Blocks.fold 128 (fun count (_ : byte[]) -> count + 1L) 0L pending bytes

        count |> shouldEqual (total / 128L)
        int64 rest.Length |> shouldEqual (total % 128L)
