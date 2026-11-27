# LibDemos

This repository provides cryptographic tools for digital democracies in a SwiftPM package.

It follows the API of the TS package [@ondemos/core](https://github.com/p2party/libdemos-ts).

The code has not undergone any external security audits yet. Use at your own risk.

## Functionality

This library relies heavily on Ed25519 public-secret key pairs and their related operations, which are provided by [libsodium](https://github.com/jedisct1/libsodium), which is a battle-tested project.
We import the [c-libdemos](https://github.com/p2party/libdemos) library for the functionality that is not provided by CryptoKit and as a fallback in case CryptoKit is not available in the platform.

In the [LibDemos](Sources/LibDemos) folder, there are functions that enable private liquid democracy according to [this paper](https://arxiv.org/pdf/2302.14421). There is an example in the [Tests](Tests) folder.

There is [Shamir secret sharing](https://en.wikipedia.org/wiki/Shamir%27s_secret_sharing) functionality in the [Shamir](Sources/LibDemos/Shamir) folder, where a user can split and restore a secret through the Shamir threshold sharing scheme. 

The library also has mnemonic generation, validation and Ed25519 key pair from mnemonic functionality that was inspired by [bip39](https://github.com/bitcoinjs/bip39) but instead of Blake2b we use Argon2 and instead of SHA256 we use SHA512.

Finally, you can calculate [Merkle roots](https://en.wikipedia.org/wiki/Merkle_tree), proofs and validate proofs from trees. The relevant functionality is in the [Merkle](Sources/LibDemos/Merkle) folder. 

## Building and testing

Clone the package with `git clone --recurse-submodules https://github.com/p2party/libdemos-swift.git` and run `swift test --configuration release` in its directory. SwiftPM compiles the voting library and its pinned libsodium 1.0.22 sources. Apple platforms use the system cryptographic APIs where available. The Linux build uses the bundled native implementations.

The November 2026 update checks a fixed Argon2-to-Ed25519 derivation against the previous native release, verifies signatures and exercises short authenticated messages. The Swift key pair exposes its 32-byte public key and 64-byte secret key. Seed-based key generation requires exactly 32 bytes. [Native dependency](https://github.com/p2party/libdemos/commit/6f985d65e2f7bac33e919cc6c15e5248a181113d)

## License

The source code is licensed under the terms of the Affero General Public License version 3.0 (see [LICENSE](LICENSE)).

## Copyright

Copyright (C) 2024 Deliberative Technologies P.C.
