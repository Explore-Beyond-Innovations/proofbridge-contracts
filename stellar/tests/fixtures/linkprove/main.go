// Command linkprove is the Soroban fixture writer's prover for trees that start with the genesis
// entry, on the development keys. It is pbprove's `deposit` with that one entry put first: the
// tree is [genesis, leaf...], so every claim has an older root to link to. Output is ABI-encoded
// hex on stdout.
//
//	linkprove genesis                                                         -> bytes32 the genesis-only root
//	linkprove deposit [--prev N] <nullifier> <orderHash> <isAd> <secret> <orderHash...>  -> (bytes proof, bytes32[] publicInputs)
//
// --prev N: the older root is the tree's root when it held N entries, genesis included (default:
// every entry before the claimed one). N = 1 is the genesis root.
package main

import (
	"encoding/hex"
	"fmt"
	"math/big"
	"os"
	"strconv"
	"strings"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend/groth16"
	gbls "github.com/consensys/gnark/backend/groth16/bls12-381"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/logger"

	events "github.com/Explore-Beyond-Innovations/proofbridge-circuits/events-groth16"
)

const genesisSide = 255

func fail(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "linkprove: "+f+"\n", a...)
	os.Exit(1)
}

func word(h string) [32]byte {
	b, err := hex.DecodeString(strings.TrimPrefix(h, "0x"))
	if err != nil || len(b) > 32 {
		fail("bad word %q", h)
	}
	var w [32]byte
	copy(w[32-len(b):], b)
	return w
}

func modR(h string) fr.Element {
	w := word(h)
	var e fr.Element
	e.SetBytes(w[:])
	return e
}

func canonical(h string) fr.Element {
	w := word(h)
	x := new(big.Int).SetBytes(w[:])
	if x.Cmp(fr.Modulus()) >= 0 {
		fail("%s is not below r", h)
	}
	var e fr.Element
	e.SetBigInt(x)
	return e
}

func w32(e fr.Element) []byte { b := e.Bytes(); return b[:] }

func pad32(n int) []byte {
	var w [32]byte
	big.NewInt(int64(n)).FillBytes(w[:])
	return w[:]
}

func abiProof(proof []byte, inputs [events.NPublic]fr.Element) string {
	plen := (len(proof) + 31) / 32 * 32
	out := append(pad32(64), pad32(64+32+plen)...)
	out = append(out, pad32(len(proof))...)
	out = append(out, proof...)
	out = append(out, make([]byte, plen-len(proof))...)
	out = append(out, pad32(len(inputs))...)
	for _, e := range inputs {
		out = append(out, w32(e)...)
	}
	return "0x" + hex.EncodeToString(out)
}

// genesisTree is a tree holding only the genesis entry: keccak256("ProofBridge.genesis"), side 255.
func genesisTree() *events.MMR {
	tree := events.NewMMR(events.DomainTag())
	tree.Append(events.Hash(events.KeccakModR([]byte("ProofBridge.genesis")), fr.NewElement(genesisSide)))
	return tree
}

func main() {
	logger.Disable()
	if len(os.Args) < 2 {
		fail("usage: linkprove genesis|deposit ...")
	}
	args := os.Args[2:]
	switch os.Args[1] {
	case "genesis":
		fmt.Print("0x" + hex.EncodeToString(w32(genesisTree().Root())))
	case "deposit":
		var prev uint64
		if len(args) >= 2 && args[0] == "--prev" {
			n, err := strconv.ParseUint(args[1], 10, 31)
			if err != nil || n == 0 {
				fail("--prev must be a width of at least 1")
			}
			prev, args = n, args[2:]
		}
		if len(args) < 5 {
			fail("deposit [--prev N] <nullifier> <orderHash> <isAd> <secret> <orderHash...>")
		}
		isAd, err := strconv.ParseBool(args[2])
		if err != nil {
			fail("isAd: %v", err)
		}
		var dom uint64
		if isAd {
			dom = 1
		}
		oh := modR(args[1])
		tree := genesisTree()
		var li, k uint64
		for n, l := range args[4:] {
			x := modR(l)
			i := tree.Append(events.Hash(x, fr.NewElement(dom)))
			if x.Equal(&oh) && k == 0 {
				li, k = i, uint64(n)+2 // entry number from 1; genesis is entry 1
			}
		}
		if k == 0 {
			fail("order hash not among the leaves")
		}
		if prev == 0 {
			prev = k - 1
		}
		if prev >= k {
			fail("the link needs 1 <= prev < the claimed entry's number (prev=%d, entry=%d)", prev, k)
		}
		s := events.Statement{
			NullifierHash: canonical(args[0]), OrderHash: oh, TargetRoot: tree.Root(), LeafDomain: dom,
			Secret: canonical(args[3]), Proof: tree.Prove(li),
			PrevRoot: tree.RootAt(prev), Link: tree.Link(prev),
		}
		ccs, pk, vk, err := events.DevKeys()
		if err != nil {
			fail("keys: %v", err)
		}
		a, err := s.Assignment()
		if err != nil {
			fail("assignment: %v", err)
		}
		w, err := frontend.NewWitness(a, ecc.BLS12_381.ScalarField())
		if err != nil {
			fail("witness: %v", err)
		}
		p, err := groth16.Prove(ccs, pk, w)
		if err != nil {
			fail("prove: %v", err)
		}
		pub, _ := w.Public()
		if err := groth16.Verify(p, vk, pub); err != nil {
			fail("self-verify: %v", err)
		}
		fmt.Print(abiProof(p.(*gbls.Proof).MarshalSolidity(), s.Public()))
	default:
		fail("unknown subcommand %q", os.Args[1])
	}
}
