// Copyright (c) 2026 The Litecoin Core developers
// Distributed under the MIT software license, see the accompanying file COPYING.

// Command profile restores only deterministic public Litecoin regtest fixtures.
package main

import (
	"bytes"
	"crypto"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/pornin/go-fn-dsa/fndsa"
)

const count = 64 * 2 * 32
const originalFalcon = crypto.Hash(0xffffffff)

type result struct {
	PK        []byte            `json:"pk"`
	Xonly     string            `json:"xonly"`
	Program   string            `json:"program"`
	Sig       []byte            `json:"sig"`
	Co        map[string][]byte `json:"co"`
	Stock     string            `json:"stock"`
	WidthOnly string            `json:"width_only"`
	Sampler   string            `json:"sampler"`
}

// derive takes a fixture number, never a user seed.
func derive(i int, purpose string) []byte {
	var backup [32]byte
	n := uint32(i / 64)
	if n == 0 {
		for j := range backup {
			backup[j] = byte(j)
		}
	} else {
		backup = sha256.Sum256(binary.BigEndian.AppendUint32([]byte("Litecoin/Regtest/Falcon/Corpus/v1"), n))
	}
	branch, index := byte(i/32%2), uint32(i%32)
	if index >= 28 {
		index = [4]uint32{0x7fffffff, 0x80000000, 0xfffffffe, 0xffffffff}[index-28]
	}
	return expand(backup[:], 0x82, branch, index, purpose)
}

// expand keeps standalone and hybrid keys on separate Restore/v1 paths.
func expand(backup []byte, suite, branch byte, index uint32, purpose string) []byte {
	path := append([]byte("Litecoin/Regtest/PQ/Restore/v1"), suite, branch)
	mac := hmac.New(sha512.New, backup)
	mac.Write(binary.BigEndian.AppendUint32(path, index))
	mac.Write([]byte(purpose))
	return mac.Sum(nil)
}

func program(pk, xonly []byte) string {
	tag := sha256.Sum256([]byte("Litecoin/Regtest/PQ/Key"))
	h := sha256.New()
	h.Write(tag[:])
	h.Write(tag[:])
	h.Write([]byte{0x82})
	h.Write(pk)
	h.Write(xonly)
	return hex.EncodeToString(h.Sum(nil))
}

// restore compares the stock, width-only and sampler controls with the full profile.
func restore(i, offset int, messages map[string][]string) result {
	seed := [48]byte(derive(i+offset, "/pq")[:48])
	var scalar btcec.ModNScalar
	if scalar.SetByteSlice(derive(i+offset, "/schnorr")[:32]) || scalar.IsZero() {
		panic("invalid fixture scalar")
	}
	co := btcec.PrivKeyFromScalar(&scalar)
	xonly := schnorr.SerializePubKey(co.PubKey())
	input := bytes.NewReader(seed[:])
	_, base, err := fndsa.KeyGen(9, input)
	if err != nil || input.Len() != 16 {
		panic("unexpected stock keygen")
	}
	width := fndsa.FalconWidth(seed)
	_, sampled := fndsa.FalconProfile(seed, false)
	sk, pk := fndsa.FalconProfile(seed, true)
	r := result{PK: pk, Xonly: hex.EncodeToString(xonly), Program: program(pk, xonly),
		Stock: program(base, xonly), WidthOnly: program(width, xonly), Sampler: program(sampled, xonly),
		Co: make(map[string][]byte)}
	for _, name := range []string{"oqs", "bc", "go"} {
		msg, err := hex.DecodeString(messages[name][i])
		if err != nil || len(msg) != 32 {
			panic("invalid fixture digest")
		}
		sig, err := schnorr.Sign(co, msg)
		if err != nil || !sig.Verify(msg, co.PubKey()) {
			panic("invalid co-signature")
		}
		r.Co[name] = sig.Serialize()
		if name == "go" {
			r.Sig, err = fndsa.Sign(nil, sk, nil, originalFalcon, msg)
			if err != nil || !fndsa.Verify(pk, nil, originalFalcon, msg, r.Sig) {
				panic("invalid Falcon signature")
			}
		}
	}
	return r
}

func main() {
	holdout := flag.Bool("holdout", false, "Use backups 64 through 127")
	funding := flag.String("mnemonic-funding", "", "Rebuild the public mnemonic test payments for this regtest txid")
	flag.Parse()
	if *funding != "" {
		if *holdout || flag.NArg() != 0 {
			panic("unexpected mnemonic test argument")
		}
		mnemonicPayments(*funding)
		return
	}
	offset := 0
	if *holdout {
		offset = count
	}
	var messages map[string][]string
	if err := json.NewDecoder(io.LimitReader(os.Stdin, 1000000)).Decode(&messages); err != nil {
		panic(err)
	}
	if len(messages) != 3 || len(messages["go"]) != count || len(messages["bc"]) != count || len(messages["oqs"]) != count {
		panic("expected three public fixture digest lists")
	}
	results := make([]result, count)
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for i := range jobs {
				results[i] = restore(i, offset, messages)
			}
		})
	}
	for i := range count {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	if err := json.NewEncoder(os.Stdout).Encode(results); err != nil {
		panic(err)
	}
	fmt.Fprintln(os.Stderr, "Go recovered and signed", len(results), "fixtures")
}
