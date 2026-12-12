// Copyright (c) 2026 The Litecoin Core developers
// Distributed under the MIT software license, see the accompanying file COPYING.

using System;
using System.Buffers.Binary;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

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

/// <summary>Recreate restore.py's six public Falcon hybrid keys without importing a private key.</summary>
static class Program
{
    static byte[] Derive(byte branch, uint index, string purpose)
    {
        byte[] backup = Enumerable.Range(0, 32).Select(n => (byte)n).ToArray();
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

    static void Main()
    {
        string[] messages = JsonSerializer.Deserialize<string[]>(Console.In.ReadToEnd());
        if (messages == null || (messages.Length != 0 && messages.Length != 6))
            throw new ArgumentException("Expected zero or six hex digests");

        var results = new object[6];
        var curve = SecNamedCurves.GetByName("secp256k1");
        for (int i = 0; i < results.Length; ++i)
        {
            byte branch = (byte)(i / 3);
            uint index = (uint)(i % 3);
            var source = new FixtureRandom(Derive(branch, index, "/pq")[..48]);
            var generator = new FalconKeyPairGenerator();
            generator.Init(new FalconKeyGenerationParameters(source, FalconParameters.falcon_512));
            var pair = generator.GenerateKeyPair();
            var pub = (FalconPublicKeyParameters)pair.Public;
            byte[] pk = [0x09, .. pub.GetEncoded()];
            if (!source.Consumed || pk.Length != 897)
                throw new InvalidOperationException("Unexpected Falcon key format");

            var scalar = new BigInteger(1, Derive(branch, index, "/schnorr")[..32]);
            byte[] xonly = curve.G.Multiply(scalar).Normalize().AffineXCoord.GetEncoded();
            byte[] tag = SHA256.HashData(Encoding.ASCII.GetBytes("Litecoin/Regtest/PQ/Key"));
            byte[] script = SHA256.HashData([.. tag, .. tag, 0x82, .. pk, .. xonly]);
            byte[] sig = messages.Length == 0 ? [] :
                Sign((FalconPrivateKeyParameters)pair.Private, pub, Convert.FromHexString(messages[i]));
            results[i] = new { branch, index, pk, xonly, program = Convert.ToHexStringLower(script), sig };
        }
        Console.WriteLine(JsonSerializer.Serialize(results));
    }
}
