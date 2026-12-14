// Copyright (c) 2026 The Litecoin Core developers
// Distributed under the MIT software license, see the accompanying file COPYING.

package main

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/pornin/go-fn-dsa/fndsa"
)

// Only the public, all-zero 256-bit BIP39 English example with no passphrase.
func mnemonicBackup() []byte {
	words := strings.Repeat("abandon ", 23) + "art"
	seed, err := pbkdf2.Key(sha512.New, words, []byte("mnemonic"), 2048, 64)
	if err != nil {
		panic(err)
	}
	mac := hmac.New(sha512.New, seed)
	mac.Write([]byte("Litecoin/Regtest/PQ/Mnemonic/v1"))
	return mac.Sum(nil)[:32]
}

func taggedHash(label string, data ...[]byte) []byte {
	tag := sha256.Sum256([]byte(label))
	h := sha256.New()
	h.Write(tag[:])
	h.Write(tag[:])
	for _, chunk := range data {
		h.Write(chunk)
	}
	return h.Sum(nil)
}

// No secret fields are exported to the funding wallet.
type fixtureKey struct {
	Program []byte
	Public  []byte
	Xonly   []byte
	co      *btcec.PrivateKey
	ml      *mldsa44.PrivateKey
	falcon  []byte
}

func fixtureDerive(root []byte, suite, branch byte, index uint32) fixtureKey {
	var k fixtureKey
	seed := expand(root, suite, branch, index, "/pq")
	switch suite & 0x7f {
	case 1:
		pk, sk := mldsa44.NewKeyFromSeed((*[32]byte)(seed))
		k.Public, k.ml = pk.Bytes(), sk
	case 2:
		k.falcon, k.Public = fndsa.FalconProfile([48]byte(seed), true)
	default:
		panic("unknown test suite")
	}
	if suite&0x80 != 0 {
		var scalar btcec.ModNScalar
		if scalar.SetByteSlice(expand(root, suite, branch, index, "/schnorr")[:32]) || scalar.IsZero() {
			panic("invalid fixture scalar")
		}
		k.co = btcec.PrivKeyFromScalar(&scalar)
		k.Xonly = schnorr.SerializePubKey(k.co.PubKey())
	}
	k.Program = taggedHash("Litecoin/Regtest/PQ/Key", []byte{suite}, k.Public, k.Xonly)
	return k
}

func (k *fixtureKey) sign(msg []byte) [][]byte {
	var sig []byte
	var err error
	if k.ml != nil {
		sig = make([]byte, mldsa44.SignatureSize)
		err = mldsa44.SignTo(k.ml, msg, nil, true, sig)
	} else {
		sig, err = fndsa.Sign(nil, k.falcon, nil, originalFalcon, msg)
	}
	if err != nil {
		panic(err)
	}
	if k.co == nil {
		return [][]byte{sig}
	}
	co, err := schnorr.Sign(k.co, msg)
	if err != nil {
		panic(err)
	}
	return [][]byte{sig, co.Serialize()}
}

// Rebuild the fixed v2 self-transfer locally. The caller supplies only the funding txid.
func fixtureMessages(txid []byte, first int, keys []fixtureKey, dest fixtureKey) [][]byte {
	var prevouts, amounts, scripts, sequences []byte
	for i, k := range keys {
		prevouts = binary.LittleEndian.AppendUint32(append(prevouts, txid...), uint32(first+i))
		amounts = binary.LittleEndian.AppendUint64(amounts, 100000000)
		scripts = append(append(scripts, 34, 0x54, 32), k.Program...)
		sequences = binary.LittleEndian.AppendUint32(sequences, 0xfffffffd)
	}
	output := binary.LittleEndian.AppendUint64(nil, uint64(len(keys))*100000000-20000)
	output = append(append(output, 34, 0x54, 32), dest.Program...)
	// Epoch, SIGHASH_DEFAULT, transaction version 2 and zero locktime.
	prefix := []byte{0, 0, 2, 0, 0, 0, 0, 0, 0, 0}
	for _, data := range [][]byte{prevouts, amounts, scripts, sequences, output} {
		h := sha256.Sum256(data)
		prefix = append(prefix, h[:]...)
	}
	messages := make([][]byte, len(keys))
	for i, k := range keys {
		index := binary.LittleEndian.AppendUint32([]byte{0}, uint32(i))
		sighash := taggedHash("TapSighash", prefix, index)
		messages[i] = taggedHash("Litecoin/Regtest/PQ/Spend", k.Program, sighash)
	}
	return messages
}

type fixtureSpend struct {
	Inputs     []fixtureKey
	Change     fixtureKey
	Return     fixtureKey
	Messages   [][]byte
	Signatures [][][]byte
	BatchNS    []int64
	Repeats    int
}

// Batch short operations to exceed coarse timer resolution. Discard the warm-up.
func (s *fixtureSpend) measure() {
	s.Signatures = make([][][]byte, len(s.Inputs))
	s.Repeats = 256 / len(s.Inputs)
	for trial := 0; trial <= 21; trial++ {
		start := time.Now()
		for range s.Repeats {
			for i := range s.Inputs {
				s.Signatures[i] = s.Inputs[i].sign(s.Messages[i])
			}
		}
		elapsed := time.Since(start)
		if trial > 0 {
			s.BatchNS = append(s.BatchNS, elapsed.Nanoseconds())
		}
	}
}

func mnemonicPayments(funding string) {
	txid, err := hex.DecodeString(funding)
	if err != nil || len(txid) != 32 {
		panic("expected a 32-byte regtest txid")
	}
	slices.Reverse(txid)
	root := mnemonicBackup()
	var payments []fixtureSpend
	first := 0
	for _, suite := range []byte{1, 0x81, 2, 0x82} {
		target := fixtureDerive(root, suite, 0, 9)
		var index uint32
		for change, size := range []int{1, 8} {
			var s fixtureSpend
			for range size {
				s.Inputs = append(s.Inputs, fixtureDerive(root, suite, 0, index))
				index++
			}
			s.Change = fixtureDerive(root, suite, 1, uint32(change))
			s.Return = target
			s.Messages = fixtureMessages(txid, first, s.Inputs, s.Change)
			s.measure()
			payments = append(payments, s)
			first += size
		}
	}
	if err := json.NewEncoder(os.Stdout).Encode(payments); err != nil {
		panic(err)
	}
}
