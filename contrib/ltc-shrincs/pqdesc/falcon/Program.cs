// Copyright (c) 2026 The Litecoin Core developers
// Distributed under the MIT software license, see the accompanying file COPYING.

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Pqc.Crypto.Falcon;
using Org.BouncyCastle.Security;

/// <summary>Supply exactly one deterministic key-generation input for a public test fixture.</summary>
sealed class FixtureRandom(byte[] input) : SecureRandom
{
    public bool Consumed { get; private set; }

    public override void NextBytes(byte[] bytes)
    {
        if (Consumed || bytes.Length != 48 || input.Length != 48)
            throw new InvalidOperationException("Unexpected Falcon keygen input request");
        input.CopyTo(bytes, 0);
        Consumed = true;
    }
}

/// <summary>Recreate the public Falcon hybrid fixtures without importing a private key.</summary>
static class Program
{
    /// <summary>Keep backup zero compatible with the original six addresses.</summary>
    static byte[] Backup(uint number)
    {
        if (number == 0)
            return Enumerable.Range(0, 32).Select(n => (byte)n).ToArray();
        byte[] data = [.. Encoding.ASCII.GetBytes("Litecoin/Regtest/Falcon/Corpus/v1"), 0, 0, 0, 0];
        BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(data.Length - 4), number);
        return SHA256.HashData(data);
    }

    static byte[] Derive(byte[] backup, byte branch, uint index, string purpose)
    {
        byte[] path = [.. Encoding.ASCII.GetBytes("Litecoin/Regtest/PQ/Restore/v1"), 0x82, branch, 0, 0, 0, 0];
        BinaryPrimitives.WriteUInt32BigEndian(path.AsSpan(path.Length - 4), index);
        byte[] data = [.. path, .. Encoding.ASCII.GetBytes(purpose)];
        return HMACSHA512.HashData(backup, data);
    }

    /// <summary>Pad a verified compressed signature to the regtest witness length.</summary>
    static byte[] Sign(FalconPrivateKeyParameters key, FalconPublicKeyParameters pub, byte[] digest)
    {
        if (digest.Length != 32)
            throw new ArgumentException("Expected a v4 spend digest");
        var signer = new FalconSigner();
        signer.Init(true, key);
        var verifier = new FalconSigner();
        verifier.Init(false, pub);
        for (int attempt = 0; attempt < 16; ++attempt)
        {
            byte[] signature = signer.GenerateSignature(digest);
            if (signature.Length > 666)
                continue;
            if (!verifier.VerifySignature(digest, signature))
                throw new InvalidOperationException("Falcon verification failed");
            Array.Resize(ref signature, 666);
            return signature;
        }
        throw new InvalidOperationException("No signature fit the padded encoding");
    }

    static void Main(string[] args)
    {
        bool holdout = args.SequenceEqual(new[] { "--holdout" });
        bool corpus = holdout || args.SequenceEqual(new[] { "--corpus" });
        if (!corpus && args.Length != 0)
            throw new ArgumentException("Expected --corpus, --holdout or no arguments");
        string input = Console.In.ReadToEnd();
        string[] messages = corpus ? JsonSerializer.Deserialize<Dictionary<string, string[]>>(input)["bc"]
                                   : JsonSerializer.Deserialize<string[]>(input);
        int count = corpus ? 4096 : 6;
        if (messages == null || (messages.Length != count && (corpus || messages.Length != 0)))
            throw new ArgumentException("Wrong number of fixture digests");

        var results = new object[count];
        var curve = SecNamedCurves.GetByName("secp256k1");
        uint[] edges = [0x7fffffff, 0x80000000, 0xfffffffe, 0xffffffff];
        Parallel.For(0, count, new ParallelOptions { MaxDegreeOfParallelism = 3 }, i =>
        {
            byte[] backup = Backup((uint)i / 64 + (holdout ? 64u : 0u));
            byte branch = (byte)(corpus ? i / 32 % 2 : i / 3);
            uint slot = (uint)(i % (corpus ? 32 : 3));
            uint index = slot < 28 ? slot : edges[slot - 28];
            var source = new FixtureRandom(Derive(backup, branch, index, "/pq")[..48]);
            var generator = new FalconKeyPairGenerator();
            generator.Init(new FalconKeyGenerationParameters(source, FalconParameters.falcon_512));
            var pair = generator.GenerateKeyPair();
            var pub = (FalconPublicKeyParameters)pair.Public;
            byte[] pk = [0x09, .. pub.GetEncoded()];
            if (!source.Consumed || pk.Length != 897)
                throw new InvalidOperationException("Unexpected Falcon key format");

            var scalar = new BigInteger(1, Derive(backup, branch, index, "/schnorr")[..32]);
            if (scalar.SignValue == 0 || scalar.CompareTo(curve.N) >= 0)
                throw new InvalidOperationException("Invalid Schnorr scalar");
            byte[] xonly = curve.G.Multiply(scalar).Normalize().AffineXCoord.GetEncoded();
            byte[] tag = SHA256.HashData(Encoding.ASCII.GetBytes("Litecoin/Regtest/PQ/Key"));
            byte[] script = SHA256.HashData([.. tag, .. tag, 0x82, .. pk, .. xonly]);
            byte[] sig = messages.Length == 0 ? [] :
                Sign((FalconPrivateKeyParameters)pair.Private, pub, Convert.FromHexString(messages[i]));
            string program = Convert.ToHexStringLower(script);
            results[i] = corpus ? new { pk, xonly = Convert.ToHexStringLower(xonly), program, sig }
                                : new { branch, index, pk, xonly, program, sig };
        });
        Console.WriteLine(JsonSerializer.Serialize(results));
    }
}
