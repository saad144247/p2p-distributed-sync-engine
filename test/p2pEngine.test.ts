import * as assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import {
  DEFAULT_CONFIG,
  NodeConfig,
  P2PNode,
  MerkleLogEngine,
  createSignedEnvelope,
  decryptFromPeer,
  encryptForPeer,
  generateIdentity,
  sha256Hex,
  verifySignedEnvelope,
} from '../src/index';

function createTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeTestConfig(
  name: string,
  dataDir: string,
  bootstrapPeers: NodeConfig['bootstrapPeers'] = []
): NodeConfig {
  return {
    ...DEFAULT_CONFIG,
    nodeName: name,
    bindHost: '127.0.0.1',
    tcpPort: 0,
    udpPort: 0,
    enableMulticast: false,
    dataDir,
    chunkSizeBytes: 512,
    heartbeatIntervalMs: 250,
    peerExpiryMs: 5000,
    bootstrapPeers,
  };
}

async function waitForCondition(
  predicate: () => boolean,
  timeoutMs = 5000,
  intervalMs = 25
): Promise<void> {
  const start = Date.now();
  while (!predicate()) {
    if (Date.now() - start > timeoutMs) {
      throw new Error(`Timed out after ${timeoutMs}ms waiting for condition.`);
    }
    await new Promise((resolve) => setTimeout(resolve, intervalMs));
  }
}

describe('P2P Distributed Sync & Messaging Engine', function () {
  const tempDirs: string[] = [];

  afterEach(() => {
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop();
      if (dir && fs.existsSync(dir)) {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  it('signs and verifies Ed25519 envelopes and rejects tampered payloads', () => {
    const idA = generateIdentity();
    const idB = generateIdentity();

    const envelope = createSignedEnvelope(idA, 'TEST_EVENT', { hello: 'peer-b' });
    const validResult = verifySignedEnvelope(envelope);
    assert.equal(validResult.valid, true);

    // Tamper with payload
    const tampered = {
      ...envelope,
      payload: { hello: 'mutated' },
    };
    const tamperedResult = verifySignedEnvelope(tampered);
    assert.equal(tamperedResult.valid, false);

    // Wrong nodeId for public key
    const wrongIdEnvelope = {
      ...envelope,
      senderNodeId: idB.nodeId,
    };
    assert.equal(verifySignedEnvelope(wrongIdEnvelope).valid, false);
  });

  it('performs X25519 ECDH + HKDF + AES-256-GCM end-to-end encryption and decryption', () => {
    const alice = generateIdentity();
    const bob = generateIdentity();

    const secretText = 'Confidential distributed state payload #42';
    const encrypted = encryptForPeer(alice, bob.dhPublicKeyPem, secretText);
    assert.equal(encrypted.algorithm, 'aes-256-gcm');

    const decryptedByBob = decryptFromPeer(bob, alice.dhPublicKeyPem, encrypted).toString('utf8');
    assert.equal(decryptedByBob, secretText);

    // Eve cannot decrypt with her own private key
    const eve = generateIdentity();
    assert.throws(() => {
      decryptFromPeer(eve, alice.dhPublicKeyPem, encrypted);
    });
  });

  it('builds Merkle tree roots, generates valid Merkle inclusion proofs, and detects state vector diffs', () => {
    const dir = createTempDir('merkle-unit-');
    tempDirs.push(dir);

    const logA = new MerkleLogEngine('node-alpha-id', dir);
    const logB = new MerkleLogEngine('node-beta-id', dir);

    const e0 = logA.appendLocalEntry('CHAT_MESSAGE', 'first-block');
    const e1 = logA.appendLocalEntry('CHAT_MESSAGE', 'second-block');
    const e2 = logA.appendLocalEntry('FILE_CHUNK', Buffer.from('chunk-bytes'));

    assert.equal(logA.getLength(), 3);
    const rootA = logA.getMerkleRoot();
    assert.equal(rootA.length, 64);

    // Verify Merkle inclusion proof for index 1
    const proof1 = logA.getMerkleProof(1);
    const proofValid = MerkleLogEngine.verifyMerkleProof(e1.hash, 1, proof1, rootA);
    assert.equal(proofValid, true);
    assert.equal(MerkleLogEngine.verifyMerkleProof(e0.hash, 1, proof1, rootA), false);

    // Sync plan from B's empty state vector
    const plan = logA.computeSyncPlan(logB.getStateVector());
    assert.deepEqual(plan.localIndicesToSend, [0, 1, 2]);
    assert.equal(plan.merkleRootMatches, false);

    // Replicate all entries into logB
    assert.equal(logB.ingestRemoteEntry(e0), true);
    assert.equal(logB.ingestRemoteEntry(e1), true);
    assert.equal(logB.ingestRemoteEntry(e2), true);

    assert.equal(logB.getMerkleRoot(), logA.getMerkleRoot());
    const syncedPlan = logA.computeSyncPlan(logB.getStateVector());
    assert.equal(syncedPlan.merkleRootMatches, true);
    assert.deepEqual(syncedPlan.localIndicesToSend, []);
    assert.deepEqual(syncedPlan.missingIndicesForRemote, []);
  });

  it('discovers peers via UDP/bootstrap, authenticates over TCP, exchanges encrypted chat, and replicates chunked files', async () => {
    const dirA = createTempDir('p2p-node-a-');
    const dirB = createTempDir('p2p-node-b-');
    const sourceFileDir = createTempDir('p2p-src-file-');
    tempDirs.push(dirA, dirB, sourceFileDir);

    const nodeA = new P2PNode(makeTestConfig('node-alpha', dirA));
    await nodeA.start();

    const nodeB = new P2PNode(
      makeTestConfig('node-beta', dirB, [
        {
          nodeId: nodeA.nodeId,
          host: '127.0.0.1',
          tcpPort: nodeA.tcpPort,
          udpPort: nodeA.udpPort,
        },
      ])
    );
    await nodeB.start();

    try {
      await waitForCondition(
        () =>
          nodeA.getConnectedPeers().some((p) => p.peerNodeId === nodeB.nodeId) &&
          nodeB.getConnectedPeers().some((p) => p.peerNodeId === nodeA.nodeId)
      );

      const receivedByB: string[] = [];
      nodeB.on('chat:message', (msg) => {
        if (msg.senderNodeId === nodeA.nodeId) {
          receivedByB.push(msg.plaintext);
        }
      });

      const cipherPayloadText = 'Hello Bob over encrypted P2P channel!';
      const sendRes = nodeA.sendEncryptedMessage(nodeB.nodeId, cipherPayloadText);
      assert.equal(sendRes.deliveredDirect, true);

      await waitForCondition(() => receivedByB.includes(cipherPayloadText));
      assert.ok(receivedByB.includes(cipherPayloadText));

      // Create a multi-chunk file (~1800 bytes with 512-byte chunks => 4 chunks) and sync via log
      const sampleFilePath = path.join(sourceFileDir, 'distributed-manifest.txt');
      const sampleContent = 'P2P-CHUNK-DATA-'.repeat(130);
      const expectedSha256 = sha256Hex(Buffer.from(sampleContent, 'utf8'));
      fs.writeFileSync(sampleFilePath, sampleContent, 'utf8');

      const syncSummary = await nodeA.syncFile(sampleFilePath);
      assert.equal(syncSummary.totalChunks, 4);
      assert.equal(syncSummary.fileSha256, expectedSha256);

      await waitForCondition(() => {
        const filesOnB = nodeB.getReassembledFiles();
        return filesOnB.some((f) => f.fileSha256 === expectedSha256 && f.complete && Boolean(f.writtenPath));
      });

      await waitForCondition(
        () => nodeA.logEngine.getMerkleRoot() === nodeB.logEngine.getMerkleRoot()
      );

      const syncedFileRecord = nodeB
        .getReassembledFiles()
        .find((f) => f.fileSha256 === expectedSha256);
      assert.ok(syncedFileRecord?.writtenPath);
      const writtenContent = fs.readFileSync(syncedFileRecord.writtenPath, 'utf8');
      assert.equal(writtenContent, sampleContent);
    } finally {
      await nodeB.stop();
      await nodeA.stop();
    }
  });
});