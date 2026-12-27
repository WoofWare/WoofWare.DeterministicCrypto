namespace WoofWare.DeterministicCrypto.Test

open System
open System.IO
open System.Reflection
open System.Reflection.Metadata
open System.Reflection.PortableExecutable
open FsUnitTyped
open NUnit.Framework
open WoofWare.DeterministicCrypto

/// The library's compiled assembly calls nothing that reads the machine it runs on, and nothing of the host's own
/// cryptography, so that its answers are functions of its arguments.
///
/// This denies by default: every member that the assembly refers to outside itself and FSharp.Core must be in
/// `hostFreeMembers.txt`, each of whose lines was reviewed. FSharp.Core's few members that reach the host are banned one
/// by one. Members are matched by name, so this cannot see a culture-sensitive overload of a listed one.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestLibraryIsHostFree =

    let rec private typeName (reader : MetadataReader) (handle : TypeReferenceHandle) : string =
        let reference = reader.GetTypeReference handle

        match reference.ResolutionScope.Kind with
        | HandleKind.TypeReference ->
            typeName reader (TypeReferenceHandle.op_Explicit reference.ResolutionScope)
            + "+"
            + reader.GetString reference.Name
        | _ -> reader.GetString reference.Namespace + "." + reader.GetString reference.Name

    /// The type that a reference to a member names, which for an instantiation of a generic type is that type. `None`
    /// for a type of the assembly's own.
    let private owner (reader : MetadataReader) (parent : EntityHandle) : string option =
        match parent.Kind with
        | HandleKind.TypeReference -> Some (typeName reader (TypeReferenceHandle.op_Explicit parent))
        | HandleKind.TypeSpecification ->
            let specification =
                reader.GetTypeSpecification (TypeSpecificationHandle.op_Explicit parent)

            let mutable blob = reader.GetBlobReader specification.Signature

            match blob.ReadSignatureTypeCode () with
            | SignatureTypeCode.GenericTypeInstance ->
                blob.ReadSignatureTypeCode () |> ignore<SignatureTypeCode>
                let generic = blob.ReadTypeHandle ()

                if generic.Kind = HandleKind.TypeReference then
                    Some (typeName reader (TypeReferenceHandle.op_Explicit generic))
                else
                    None
            | other -> Some $"a type specification that starts with %O{other}"
        | HandleKind.TypeDefinition -> None
        | other -> Some $"a parent that is a %O{other}"

    /// Every member outside itself that the assembly in `image` refers to, as `Type::Member`.
    let private references (image : Stream) : Set<string> =
        use pe = new PEReader (image)
        let reader = pe.GetMetadataReader ()

        [
            for handle in reader.MemberReferences do
                let reference = reader.GetMemberReference handle

                match owner reader reference.Parent with
                | Some owner -> $"%s{owner}::%s{reader.GetString reference.Name}"
                | None -> ()

            // What it imports from native libraries.
            for handle in reader.MethodDefinitions do
                let method = reader.GetMethodDefinition handle

                if method.Attributes.HasFlag MethodAttributes.PinvokeImpl then
                    $"P/Invoke::%s{reader.GetString method.Name}"
        ]
        |> Set.ofList

    let private isOfFSharpCore (name : string) : bool =
        name.StartsWith ("Microsoft.FSharp.", StringComparison.Ordinal)

    /// The members of FSharp.Core that reach the console, or end the process.
    let private banned : Set<string> =
        let printing =
            [
                "PrintFormat"
                "PrintFormatLine"
                "PrintFormatToError"
                "PrintFormatLineToError"
            ]

        [
            for name in printing do
                $"Microsoft.FSharp.Core.ExtraTopLevelOperators::%s{name}"
                $"Microsoft.FSharp.Core.PrintfModule::%s{name}"
            for name in [ "ConsoleIn" ; "ConsoleOut" ; "ConsoleError" ; "Exit" ] do
                $"Microsoft.FSharp.Core.Operators::%s{name}"
        ]
        |> Set.ofList

    /// The members in `hostFreeMembers.txt`, each with whether every build refers to it.
    let private reviewed : Lazy<Map<string, bool>> =
        lazy
            let name = "WoofWare.DeterministicCrypto.Test.hostFreeMembers.txt"

            use stream =
                match Assembly.GetExecutingAssembly().GetManifestResourceStream name with
                | null -> failwith $"the test assembly has no resource %s{name}"
                | stream -> stream

            use reader = new StreamReader (stream)

            reader.ReadToEnd().Split '\n'
            |> Array.map _.Trim()
            |> Array.filter (fun line -> line <> "" && not (line.StartsWith '#'))
            |> Array.map (fun line ->
                let perhaps = "Perhaps "

                if line.StartsWith (perhaps, StringComparison.Ordinal) then
                    line.Substring perhaps.Length, false
                else
                    line, true
            )
            |> Map.ofArray

    let private library : Lazy<Set<string>> =
        lazy
            use image = File.OpenRead typeof<DigestAlgorithm>.Assembly.Location
            references image

    let private unreviewed (references : Set<string>) : Set<string> =
        references
        |> Set.filter (fun name ->
            if isOfFSharpCore name then
                banned.Contains name
            else
                not (reviewed.Force().ContainsKey name)
        )

    [<Test>]
    let ``the library refers only to what was reviewed`` () : unit =
        let unreviewed = unreviewed (library.Force ())

        if not unreviewed.IsEmpty then
            let unreviewed = String.concat "\n" unreviewed

            failwith
                $"The library refers to these members. For each, make sure that its answer depends on nothing but its arguments, and add it to hostFreeMembers.txt:\n%s{unreviewed}"

    [<Test>]
    let ``nothing is listed that the library does not use`` () : unit =
        reviewed.Force ()
        |> Map.filter (fun name isAlwaysUsed -> isAlwaysUsed && not (library.Force().Contains name))
        |> shouldEqual Map.empty

    /// The test assembly does what the library must not, in ways that differ from what is allowed by the member alone.
    [<Test>]
    let ``a read of the host is seen`` () : unit =
        System.Globalization.CultureInfo.CurrentCulture
        |> ignore<System.Globalization.CultureInfo>


        use image = File.OpenRead (Assembly.GetExecutingAssembly().Location)
        let unreviewed = unreviewed (references image)

        for expected in
            [
                "System.Globalization.CultureInfo::get_CurrentCulture"
                "System.Security.Cryptography.SHA256::HashData"
                "System.IO.File::OpenRead"
            ] do
            unreviewed |> Set.contains expected |> shouldEqual true

    [<Test>]
    let ``FSharp.Core's ways to the console are seen`` () : unit =
        let console = "Microsoft.FSharp.Core.ExtraTopLevelOperators::PrintFormatLine"

        unreviewed (Set.ofList [ console ; "Microsoft.FSharp.Collections.ListModule::Map" ])
        |> shouldEqual (Set.singleton console)
