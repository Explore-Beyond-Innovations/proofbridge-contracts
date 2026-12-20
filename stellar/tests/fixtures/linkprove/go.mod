module proofbridge-contracts/stellar/tests/fixtures/linkprove

go 1.26.8

require (
	github.com/consensys/gnark v0.16.5
	github.com/consensys/gnark-crypto v0.22.1-0.20261109214502-1b28c4e97311
	golang.org/x/crypto v0.61.0
)

require (
	github.com/bits-and-blooms/bitset v1.25.0 // indirect
	github.com/blang/semver/v4 v4.0.0 // indirect
	github.com/fxamacker/cbor/v2 v2.9.2 // indirect
	github.com/google/pprof v0.0.0-20260802141513-ef3492d7dac3 // indirect
	github.com/mattn/go-colorable v0.1.15 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/ronanh/intcomp v1.1.1 // indirect
	github.com/rs/zerolog v1.35.1 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	golang.org/x/sync v0.24.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

require github.com/Explore-Beyond-Innovations/proofbridge-circuits/events-groth16 v0.0.0

// The monorepo layout: proof_circuits beside contracts.
replace github.com/Explore-Beyond-Innovations/proofbridge-circuits/events-groth16 => ../../../../proof_circuits/events-groth16
