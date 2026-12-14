# Peer-to-Peer (P2P) Distributed Sync & Messaging Engine

A decentralized peer-to-peer node and append-only log replication engine built in **Node.js** and **TypeScript** using native **Node Crypto**, **UDP/TCP sockets**, **Ed25519** signatures, **X25519 + AES-256-GCM** end-to-end encryption, **Merkle-tree** state vectors, and an interactive **CLI**. Every node operates autonomously without a central server, coordinator, or message broker.

---

## Architecture Overview

Each running instance is encapsulated in a `P2PNode` that coordinates five core subsystems:

1. **Identity & Cryptographic Engine (`src/crypto/cryptoEngine.ts`)**
   - Generates and persists an **Ed25519** keypair for signing and verifying protocol envelopes and deriving a deterministic 40-character hexadecimal `nodeId` from the SHA-256 digest of the signing public key.
   - Generates an **X25519** keypair for Elliptic-Curve Diffie-Hellman (ECDH) key agreement, derives a 32-byte symmetric session key via **HKDF-SHA256**, and encrypts/decrypts payloads with **AES-256-GCM** (12-byte random IV + GCM authentication tag).

2. **Local Multicast & DHT-Style Discovery (`src/discovery/peerDiscovery.ts`)**
   - Uses a `node:dgram` UDP socket supporting IPv4 multicast (`ANNOUNCE` beacons), direct bootstrap peer probing (`FIND_NODE`), and XOR-distance neighbor routing (`PEERS_RESPONSE` gossip) to discover peers dynamically.
   - Periodically broadcasts signed beacons and prunes stale peer records after `peerExpiryMs`.

3. **TCP Socket Transport & Handshake (`src/transport/socketTransport.ts`)**
   - Uses a `node:net` TCP server and client pool with newline-delimited JSON framing.
   - Performs a signed `HANDSHAKE` exchange upon connection to authenticate peers, verify public keys, bind `nodeId` identities to active sockets, and emit `peer:authenticated`.

4. **Merkle-Tree & Append-Only Log Replication (`src/log/merkleLogEngine.ts`)**
   - Persists entries sequentially as newline-delimited JSON (`append-log-<nodeId>.jsonl`) with cryptographic hash chaining (`prevHash` -> `hash`).
   - Maintains a binary **Merkle tree** over leaf entry hashes, computes the current `merkleRoot`, generates and verifies Merkle inclusion proofs, and compares `StateVector` snapshots (`computeSyncPlan`) to transfer only missing or divergent log indices.
   - Resolves conflicting entries at the same log index deterministically by comparing entry hashes.

5. **CLI & Node Orchestrator (`src/cli/cliInterface.ts`, `src/node/p2pNode.ts`, `src/index.ts`, `src/config/nodeConfig.ts`)**
   - Provides interactive slash commands (`/id`, `/peers`, `/connect`, `/msg`, `/sync`, `/log`, `/quit`) as well as direct encrypted broadcast messaging and file chunk reassembly with SHA-256 integrity verification.

---

## Tech Stack

- **Runtime & Language:** Node.js, TypeScript (`ES2022` target, CommonJS modules)
- **Cryptography:** Node.js `node:crypto` (`Ed25519`, `X25519`, `HKDF`, `AES-256-GCM`, `SHA-256`)
- **Networking:** Node.js `node:net` (TCP) and `node:dgram` (UDP / Multicast)
- **Testing:** Mocha (`ts-node/register`)

---

## How It Works

1. **Startup & Key Initialization:** A node loads or creates its Ed25519 + X25519 identity in `dataDir/identity.json`, loads or initializes its append-only log, binds its TCP and UDP sockets, and starts discovery timers.
2. **Discovery & Handshake:** Peers discover each other via UDP multicast or configured bootstrap peers (`FIND_NODE` / `ANNOUNCE`), open TCP connections, and exchange Ed25519-signed `HANDSHAKE` envelopes.
3. **State Vector & Merkle Replication:** Once authenticated, nodes exchange `StateVector` payloads containing `logLength`, `merkleRoot`, `authorHeads`, and `entryHashes`. Each node computes which indices the remote peer lacks or differs on and streams `LOG_ENTRIES` over TCP. Incoming entries are hash-chained, verified, persisted, and re-indexed into the Merkle tree.
4. **Encrypted Messaging & File Sync:**
   - **Messages:** Plaintext is encrypted per recipient using X25519 shared secret derivation + AES-256-GCM, appended to the log as `CHAT_MESSAGE`, and delivered over TCP as a signed `DIRECT_CHAT` envelope.
   - **Files:** Files are split into fixed-size chunks (`chunkSizeBytes`), recorded as `FILE_META` and `FILE_CHUNK` log entries with per-chunk SHA-256 hashes, replicated across peers, reassembled in order, and verified against the full-file SHA-256 digest before writing to `<dataDir>/synced-files/`.

---

## Installation & Setup

```bash
npm install
npm run build

Running Nodes & CLI Usage
Start Node 1:

node dist/src/index.js --name alpha --tcp-port 5001 --udp-port 6001 --data-dir ./data/alpha

Start Node 2 pointing to Node 1 as a bootstrap peer:

node dist/src/index.js --name beta --tcp-port 5002 --udp-port 6002 --data-dir ./data/beta --peer 127.0.0.1:5001:6001

Interactive CLI Commands

Command                       Description
/id	                      Display local nodeId, TCP/UDP endpoints, Merkle root,
                              and log entry count

/peers	                      List known peers, connection status, and discovery source

/connect <host:tcpPort>	      Establish a direct TCP connection and handshake with a peer

/msg <peerNodeId> <text>      Encrypt with X25519 + AES-256-GCM, append to log, and send to <peerNodeId>

/sync <filePath>	      Split a local file into chunks, append to log, and replicate to peers

/log	                      Display log entries, hash chain links, and current Merkle root

/quit	                      Gracefully stop discovery and transport sockets and exit

<text>	                      Encrypt and send <text> to all currently connected peers

Deployment Notes

Because this engine maintains persistent raw TCP (node:net) and UDP/Multicast (node:dgram) sockets, runs continuously as a long-lived peer daemon, and persists keys, append-only logs, and synced files on disk, it is intended for local multi-node runs, Linux VPS / cloud instances, or containerized nodes rather than short-lived serverless platforms like Vercel.

Running Tests
Run the Mocha test suite:

npm test

The test suite verifies:

Ed25519 envelope signing, verification, and tamper detection

X25519 ECDH + HKDF + AES-256-GCM encryption and unauthorized decryption rejection

Merkle tree root calculation, Merkle inclusion proof verification, and state vector diff planning

End-to-end two-node discovery, TCP handshake, encrypted messaging, and multi-chunk file replication with SHA-256 verification