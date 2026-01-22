# HackBitcoin2

A lightweight C++20 library for Bitcoin cryptographic primitives, including elliptic curve cryptography, hashing algorithms, and Base58 encoding. This project also includes a multi-threaded Bitcoin puzzle solver for educational purposes.

## Features

- **Elliptic Curve Cryptography (ECC)** — secp256k1 operations via [libsecp256k1](https://github.com/bitcoin-core/secp256k1)
- **Hashing Algorithms**
  - SHA-256 (single and double hash)
  - SHA-512
  - RIPEMD-160
  - HASH-160 (SHA-256 + RIPEMD-160, used for Bitcoin addresses)
  - HMAC-SHA512
- **Base58 Encoding/Decoding** — with checksum support (Base58Check)
- **P2PKH Address Generation** — generate Bitcoin addresses from private keys
- **Bitcoin Puzzle Solver** — multi-threaded key search tool (educational)

## Project Structure

```
hackbitcoin2/
├── CMakeLists.txt          # Main CMake configuration
├── Dockerfile              # Docker build environment
├── config.h.in             # Version configuration
├── src/                    # Core library source code
│   ├── base58.{cpp,h}      # Base58 encoding/decoding
│   ├── hash.{cpp,h}        # Hash wrappers (CHash256, CHash160)
│   ├── uint256.{cpp,h}     # 256-bit unsigned integer type
│   ├── crypto/             # Low-level cryptographic primitives
│   │   ├── sha256.{cpp,h}
│   │   ├── sha512.{cpp,h}
│   │   ├── ripemd160.{cpp,h}
│   │   └── hmac_sha512.{cpp,h}
│   ├── secp256k1/          # libsecp256k1 (ECC library)
│   └── util/               # Utility functions
│       └── strencodings.{cpp,h}  # Hex encoding, etc.
└── examples/               # Example programs
    ├── sha256.cpp          # SHA-256 hashing example
    ├── ripemd.cpp          # RIPEMD-160 hashing example
    ├── base58.cpp          # Base58 encoding example
    ├── ecc.cpp             # ECC public key generation
    ├── p2pkh-address.cpp   # P2PKH Bitcoin address generation
    ├── keyhunt.cpp         # Multi-threaded puzzle solver
    └── puzzle.txt          # Bitcoin puzzle addresses
```

## Requirements

- **CMake** ≥ 3.10
- **C++20** compatible compiler (GCC 10+, Clang 12+, MSVC 2019+)
- **Linux/macOS** (uses `<sys/random.h>` for secure random generation)

## Building

### Local Build

```bash
# Clone the repository
git clone https://github.com/Lagrang3/hackbitcoin2.git
cd hackbitcoin2

# Configure and build
cmake -B build -S .
cmake --build build

# Executables are in build/examples/
```

### Docker Build

```bash
# Build the Docker image
docker build -t hackbitcoin2 .

# Run the default example (sha256)
docker run --rm hackbitcoin2

# Run a specific example
docker run --rm hackbitcoin2 ./build/examples/ecc
```

## Examples

### SHA-256 Hashing

```cpp
#include "crypto/sha256.h"
#include "util/strencodings.h"

std::string s = "Hello!";
std::vector<unsigned char> input(s.begin(), s.end());
std::vector<unsigned char> result(32);

CSHA256().Write(input.data(), input.size()).Finalize(result.data());
std::cout << HexStr(result) << std::endl;
// Output: 334d016f755cd6dc58c53a86e183882f8ec14f52fb05345887c8a5edd42c87b7
```

### RIPEMD-160 Hashing

```cpp
#include "crypto/ripemd160.h"
#include "util/strencodings.h"

std::string s = "Hello!";
std::vector<unsigned char> input(s.begin(), s.end());
std::vector<unsigned char> result(20);

CRIPEMD160().Write(input.data(), input.size()).Finalize(result.data());
std::cout << HexStr(result) << std::endl;
// Output: 9bceee7d9f02b24fc0115d96d3fc89b5a2ded213
```

### Base58 Encoding

```cpp
#include "base58.h"

std::vector<unsigned char> input({0xf0, 0x0b, 0xa4});
std::cout << EncodeBase58(input) << std::endl;
// Output: 2PdTq
```

### ECC Public Key Generation

```cpp
#include "secp256k1.h"
#include "util/strencodings.h"

// Initialize secp256k1 context
secp256k1_context *ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);

// Secret key (32 bytes)
std::array<unsigned char, 32> seckey = {/* your private key */};

// Generate public key
secp256k1_pubkey pubkey;
secp256k1_ec_pubkey_create(ctx, &pubkey, seckey.data());

// Serialize compressed public key (33 bytes)
std::array<unsigned char, 33> compressed;
size_t len = 33;
secp256k1_ec_pubkey_serialize(ctx, compressed.data(), &len, &pubkey, SECP256K1_EC_COMPRESSED);

std::cout << HexStr(compressed) << std::endl;
```

### P2PKH Address Generation

```cpp
#include "base58.h"
#include "hash.h"
#include "secp256k1.h"

// After obtaining compressed_pubkey from ECC example...
std::array<unsigned char, 21> keyhash;
keyhash[0] = 0x00;  // Mainnet P2PKH prefix

CHash160()
    .Write(compressed_pubkey)
    .Finalize(Span(keyhash.begin() + 1, keyhash.end()));

std::string address = EncodeBase58Check(keyhash);
std::cout << "Address: " << address << std::endl;
```

## Running the Examples

```bash
# SHA-256 hashing
./build/examples/sha256

# RIPEMD-160 hashing
./build/examples/ripemd

# Base58 encoding
./build/examples/base58

# ECC public key generation
./build/examples/ecc

# P2PKH address generation
./build/examples/p2pkh-address
```

## Bitcoin Puzzle Solver (keyhunt)

The `keyhunt` tool attempts to solve [Bitcoin puzzles](https://privatekeys.pw/puzzles/bitcoin-puzzle-tx) by searching for private keys within a specific bit range.

### Usage

```bash
./build/examples/keyhunt <puzzle_number> [num_threads]
```

### Example

```bash
# Solve puzzle #20 using 4 threads
./build/examples/keyhunt 20 4
```

The puzzle addresses are stored in `examples/puzzle.txt`. Each line corresponds to a puzzle number (starting from 1), where the private key is constrained to `2^(n-1)` to `2^n - 1` bits.

> ⚠️ **Note**: This tool is for educational purposes only. Solving puzzles beyond ~50 bits requires significant computational resources.

## API Reference

### Hash Classes

| Class        | Description                              | Output Size |
| ------------ | ---------------------------------------- | ----------- |
| `CSHA256`    | SHA-256 hash                             | 32 bytes    |
| `CSHA512`    | SHA-512 hash                             | 64 bytes    |
| `CRIPEMD160` | RIPEMD-160 hash                          | 20 bytes    |
| `CHash256`   | Double SHA-256 (Bitcoin block hash)      | 32 bytes    |
| `CHash160`   | SHA-256 + RIPEMD-160 (Bitcoin addresses) | 20 bytes    |

### Base58 Functions

| Function              | Description                   |
| --------------------- | ----------------------------- |
| `EncodeBase58()`      | Encode bytes to Base58 string |
| `DecodeBase58()`      | Decode Base58 string to bytes |
| `EncodeBase58Check()` | Encode with 4-byte checksum   |
| `DecodeBase58Check()` | Decode and verify checksum    |

## License

This project uses code from Bitcoin Core, distributed under the MIT license. See individual source files for copyright information.

The secp256k1 library is distributed under the MIT license. See [src/secp256k1/COPYING](src/secp256k1/COPYING) for details.

## Acknowledgments

- [Bitcoin Core](https://github.com/bitcoin/bitcoin) — cryptographic primitives
- [libsecp256k1](https://github.com/bitcoin-core/secp256k1) — elliptic curve library
- [Bitcoin Puzzle Transaction](https://privatekeys.pw/puzzles/bitcoin-puzzle-tx) — puzzle addresses

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.
