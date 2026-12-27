namespace WoofWare.DeterministicCrypto

open System.Numerics

/// Whether a number is prime, or a power of a prime. The test for a prime is Baillie–PSW: the strong test to the base 2,
/// and then the strong Lucas test with Selfridge's parameters.
[<RequireQualifiedAccess>]
module internal Primality =
    let private two : BigInteger = BigInteger 2

    let private smallPrimes : BigInteger list =
        [ 2 ; 3 ; 5 ; 7 ; 11 ; 13 ; 17 ; 19 ; 23 ; 29 ; 31 ; 37 ]
        |> List.map (fun (p : int) -> BigInteger p)

    /// `n` as an odd number and the power of 2 that it is multiplied by. `n` must be above 0.
    let private split (n : BigInteger) : BigInteger * int =
        let rec go (odd : BigInteger) (twos : int) : BigInteger * int =
            if odd.IsEven then go (odd >>> 1) (twos + 1) else odd, twos

        go n 0

    /// The strong test to the base 2, for an odd `n` above 2.
    let private passesBase2 (n : BigInteger) : bool =
        let nLess1 = n - BigInteger.One
        let odd, twos = split nLess1

        let rec isMinusOneWithin (squarings : int) (x : BigInteger) : bool =
            x = nLess1
            || (squarings > 1
                && isMinusOneWithin (squarings - 1) (BigInteger.ModPow (x, two, n)))

        let x = BigInteger.ModPow (two, odd, n)
        x.IsOne || isMinusOneWithin twos x

    /// The Jacobi symbol (`a`/`n`), for an odd `n` above 0.
    let private jacobi (a : BigInteger) (n : BigInteger) : int =
        let rec go (a : BigInteger) (n : BigInteger) (sign : int) : int =
            let a = BigInteger.Remainder (a, n)
            let a = if a.Sign < 0 then a + n else a

            if a.IsZero then
                if n.IsOne then sign else 0
            else

            let odd, twos = split a
            let nMod8 = int<BigInteger>(n % BigInteger 8)

            let sign =
                if twos % 2 = 1 && (nMod8 = 3 || nMod8 = 5) then
                    -sign
                else
                    sign

            // Quadratic reciprocity.
            let sign =
                if nMod8 % 4 = 3 && int<BigInteger>(odd % BigInteger 4) = 3 then
                    -sign
                else
                    sign

            go n odd sign

        go a n 1

    /// The number whose `k`th power is `n`, if there is one. Both must be above 0.
    let private tryRoot (k : int) (n : BigInteger) : BigInteger option =
        // Newton's method, from a power of 2 that is not below the root.
        let rec go (x : BigInteger) : BigInteger =
            let next = (BigInteger (k - 1) * x + n / BigInteger.Pow (x, k - 1)) / BigInteger k
            if next >= x then x else go next

        let root = go (BigInteger.One <<< (int<int64>(n.GetBitLength ()) / k + 1))
        if BigInteger.Pow (root, k) = n then Some root else None

    /// The strong Lucas test, for an odd `n` that no small prime divides and that is not a square.
    let private passesLucas (n : BigInteger) : bool =
        let reduce (x : BigInteger) : BigInteger =
            let x = BigInteger.Remainder (x, n)
            if x.Sign < 0 then x + n else x

        /// Half of a number from 0 up to `n`.
        let half (x : BigInteger) : BigInteger = (if x.IsEven then x else x + n) >>> 1

        // 5, -7, 9, -11, and so on, up to the first that is not a square modulo `n`.
        let rec discriminant (d : int) : int option =
            match jacobi (BigInteger d) n with
            | -1 -> Some d
            // It has a factor in common with `n`, which is larger.
            | 0 -> None
            | _ -> discriminant (if d > 0 then -(d + 2) else -(d - 2))

        match discriminant 5 with
        | None -> false
        | Some d ->

        // P is 1.
        let q = reduce (BigInteger ((1 - d) / 4))
        let d = reduce (BigInteger d)
        let odd, twos = split (n + BigInteger.One)

        let rec terms
            (bit : int)
            (u : BigInteger, v : BigInteger, qToTheK : BigInteger)
            : BigInteger * BigInteger * BigInteger
            =
            if bit < 0 then
                u, v, qToTheK
            else

            // From the k-th terms to the 2k-th.
            let u = reduce (u * v)
            let v = reduce (v * v - two * qToTheK)
            let qToTheK = reduce (qToTheK * qToTheK)

            if (odd >>> bit).IsEven then
                terms (bit - 1) (u, v, qToTheK)
            else
                // And to the one after.
                terms (bit - 1) (half (reduce (u + v)), half (reduce (d * u + v)), reduce (qToTheK * q))

        let u, v, qToTheK =
            terms (int<int64>(odd.GetBitLength ()) - 2) (BigInteger.One, BigInteger.One, q)

        let rec isZeroWithin (doublings : int) (v : BigInteger) (qToTheK : BigInteger) : bool =
            v.IsZero
            || (doublings > 1
                && isZeroWithin (doublings - 1) (reduce (v * v - two * qToTheK)) (reduce (qToTheK * qToTheK)))

        u.IsZero || isZeroWithin twos v qToTheK

    /// Whether `n` is prime. This is proven to be right for every `n` below 2^64. Above that no composite number
    /// is known for which it answers true, although it is thought that there are some.
    let isPrime (n : BigInteger) : bool =
        if n < two then
            false
        else

        match smallPrimes |> List.tryFind (fun p -> (n % p).IsZero) with
        | Some p -> n = p
        | None ->
            // Whatever is below the square of the next prime has no factor left that it could have.
            n < BigInteger (41 * 41)
            || (passesBase2 n && (tryRoot 2 n).IsNone && passesLucas n)

    /// Whether `n` is a prime, or a power of one, as far as `isPrime` can tell.
    let isPrimePower (n : BigInteger) : bool =
        if n < two then
            false
        else

        // For a prime `p`, `x^p = x` modulo `p`, and so `x^n = x` if `n` is a power of `p`. For `x` of 2, a large number
        // with several prime factors hardly ever has a factor for which that is so.
        let powerLess2 = BigInteger.ModPow (two, n, n) - two

        not (BigInteger.GreatestCommonDivisor (powerLess2, n)).IsOne
        && seq { 1 .. int<int64>(n.GetBitLength ()) }
           |> Seq.choose (fun k -> tryRoot k n)
           |> Seq.exists isPrime
