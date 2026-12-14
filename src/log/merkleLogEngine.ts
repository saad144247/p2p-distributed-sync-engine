import * as fs from 'node:fs';
import * as path from 'node:path';
import { EventEmitter } from 'node:events';
import { sha256Hex } from '../crypto/cryptoEngine';

export type LogEntryKind = 'CHAT_MESSAGE' | 'FILE_META' | 'FILE_CHUNK';

export interface LogEntry {
  index: number;
  authorNodeId: string;
  kind: LogEntryKind;
  timestamp: number;
  hash: string;
  prevHash: string;
  dataBase64: string;
  metadata?: Record<string, string | number | boolean>;
}

export interface MerkleNode {
  level: number;
  offset: number;
  hash: string;
}

export interface StateVector {
  nodeId: string;
  logLength: number;
  merkleRoot: string;
  authorHeads: Record<string, number>;
  entryHashes: string[];
}

export interface SyncPlan {
  missingIndicesForRemote: number[];
  localIndicesToSend: number[];
  merkleRootMatches: boolean;
}

export class MerkleLogEngine extends EventEmitter {
  private readonly nodeId: string;
  private readonly logFilePath: string;
  private entries: LogEntry[] = [];
  private merkleLevels: string[][] = [];

  constructor(nodeId: string, dataDir: string) {
    super();
    this.nodeId = nodeId;
    fs.mkdirSync(dataDir, { recursive: true });
    this.logFilePath = path.join(dataDir, `append-log-${nodeId}.jsonl`);
    this.loadFromDisk();
    this.rebuildMerkleTree();
  }

  public getLength(): number {
    return this.entries.length;
  }

  public getEntries(): LogEntry[] {
    return [...this.entries];
  }

  public getEntry(index: number): LogEntry | undefined {
    return this.entries[index];
  }

  public getMerkleRoot(): string {
    if (this.merkleLevels.length === 0) {
      return sha256Hex('EMPTY_MERKLE_LOG');
    }
    const topLevel = this.merkleLevels[this.merkleLevels.length - 1];
    return topLevel[0] ?? sha256Hex('EMPTY_MERKLE_LOG');
  }

  public getMerkleProof(index: number): Array<{ direction: 'left' | 'right'; hash: string }> {
    if (index < 0 || index >= this.entries.length) {
      throw new Error(`Log index ${index} out of bounds [0, ${this.entries.length - 1}].`);
    }
    const proof: Array<{ direction: 'left' | 'right'; hash: string }> = [];
    let currentIdx = index;

    for (let level = 0; level < this.merkleLevels.length - 1; level += 1) {
      const layer = this.merkleLevels[level];
      const isRightNode = currentIdx % 2 === 1;
      const siblingIdx = isRightNode ? currentIdx - 1 : currentIdx + 1;
      const siblingHash = layer[siblingIdx] ?? layer[currentIdx];

      proof.push({
        direction: isRightNode ? 'left' : 'right',
        hash: siblingHash,
      });

      currentIdx = Math.floor(currentIdx / 2);
    }

    return proof;
  }

  public static verifyMerkleProof(
    leafHash: string,
    index: number,
    proof: Array<{ direction: 'left' | 'right'; hash: string }>,
    expectedRoot: string
  ): boolean {
    if (index < 0) return false;
    let computed = leafHash;
    for (const step of proof) {
      if (step.direction === 'left') {
        computed = sha256Hex(`${step.hash}:${computed}`);
      } else {
        computed = sha256Hex(`${computed}:${step.hash}`);
      }
    }
    return computed === expectedRoot;
  }

  public computeEntryHash(
    index: number,
    authorNodeId: string,
    kind: LogEntryKind,
    timestamp: number,
    prevHash: string,
    dataBase64: string,
    metadata?: Record<string, string | number | boolean>
  ): string {
    const canonical = JSON.stringify({
      index,
      authorNodeId,
      kind,
      timestamp,
      prevHash,
      dataBase64,
      metadata: metadata ?? null,
    });
    return sha256Hex(canonical);
  }

  public appendLocalEntry(
    kind: LogEntryKind,
    data: Buffer | string,
    metadata?: Record<string, string | number | boolean>
  ): LogEntry {
    const index = this.entries.length;
    const prevHash = index > 0 ? this.entries[index - 1].hash : sha256Hex('GENESIS_BLOCK');
    const timestamp = Date.now();
    const dataBase64 = (typeof data === 'string' ? Buffer.from(data, 'utf8') : data).toString('base64');
    const hash = this.computeEntryHash(
      index,
      this.nodeId,
      kind,
      timestamp,
      prevHash,
      dataBase64,
      metadata
    );

    const entry: LogEntry = {
      index,
      authorNodeId: this.nodeId,
      kind,
      timestamp,
      hash,
      prevHash,
      dataBase64,
      ...(metadata ? { metadata } : {}),
    };

    this.entries.push(entry);
    this.appendEntryToDisk(entry);
    this.rebuildMerkleTree();
    this.emit('entry:appended', entry);
    return entry;
  }

  public ingestRemoteEntry(incoming: LogEntry): boolean {
    const expectedPrevHash =
      incoming.index > 0 ? this.entries[incoming.index - 1]?.hash : sha256Hex('GENESIS_BLOCK');

    if (incoming.index > 0 && !expectedPrevHash) {
      return false;
    }

    const expectedHash = this.computeEntryHash(
      incoming.index,
      incoming.authorNodeId,
      incoming.kind,
      incoming.timestamp,
      incoming.index === 0 ? sha256Hex('GENESIS_BLOCK') : incoming.prevHash,
      incoming.dataBase64,
      incoming.metadata
    );

    if (expectedHash !== incoming.hash) {
      this.emit('entry:hash_mismatch', incoming);
      return false;
    }

    if (incoming.index > 0 && expectedPrevHash && incoming.prevHash !== expectedPrevHash) {
      this.emit('entry:chain_mismatch', incoming);
      return false;
    }

    const existing = this.entries[incoming.index];
    if (existing) {
      if (existing.hash === incoming.hash) {
        return true;
      }
      // Deterministic conflict resolution: lexicographically smaller entry hash wins
      if (incoming.hash.localeCompare(existing.hash) < 0) {
        this.entries[incoming.index] = incoming;
        this.rewriteLogToDisk();
        this.rebuildMerkleTree();
        this.emit('entry:resolved_conflict', incoming);
        return true;
      }
      return false;
    }

    if (incoming.index !== this.entries.length) {
      return false;
    }

    this.entries.push(incoming);
    this.appendEntryToDisk(incoming);
    this.rebuildMerkleTree();
    this.emit('entry:replicated', incoming);
    return true;
  }

  public getStateVector(): StateVector {
    const authorHeads: Record<string, number> = {};
    for (const entry of this.entries) {
      const current = authorHeads[entry.authorNodeId] ?? -1;
      if (entry.index > current) {
        authorHeads[entry.authorNodeId] = entry.index;
      }
    }

    return {
      nodeId: this.nodeId,
      logLength: this.entries.length,
      merkleRoot: this.getMerkleRoot(),
      authorHeads,
      entryHashes: this.entries.map((e) => e.hash),
    };
  }

  public computeSyncPlan(remoteVector: StateVector): SyncPlan {
    const localHashes = this.entries.map((e) => e.hash);
    const remoteHashes = remoteVector.entryHashes ?? [];
    const merkleRootMatches =
      this.getMerkleRoot() === remoteVector.merkleRoot &&
      localHashes.length === remoteHashes.length;

    const missingIndicesForRemote: number[] = [];
    const localIndicesToSend: number[] = [];

    const maxLen = Math.max(localHashes.length, remoteHashes.length);
    for (let i = 0; i < maxLen; i += 1) {
      const localHash = localHashes[i];
      const remoteHash = remoteHashes[i];

      if (localHash && !remoteHash) {
        localIndicesToSend.push(i);
      } else if (!localHash && remoteHash) {
        missingIndicesForRemote.push(i);
      } else if (localHash && remoteHash && localHash !== remoteHash) {
        // Both sides have an entry at index i with different hash; exchange so deterministic tie-break runs
        localIndicesToSend.push(i);
        missingIndicesForRemote.push(i);
      }
    }

    return {
      missingIndicesForRemote,
      localIndicesToSend,
      merkleRootMatches,
    };
  }

  private rebuildMerkleTree(): void {
    if (this.entries.length === 0) {
      this.merkleLevels = [];
      return;
    }

    const levels: string[][] = [];
    let currentLayer = this.entries.map((entry) => entry.hash);
    levels.push(currentLayer);

    while (currentLayer.length > 1) {
      const nextLayer: string[] = [];
      for (let i = 0; i < currentLayer.length; i += 2) {
        const left = currentLayer[i];
        const right = currentLayer[i + 1] ?? left;
        nextLayer.push(sha256Hex(`${left}:${right}`));
      }
      levels.push(nextLayer);
      currentLayer = nextLayer;
    }

    this.merkleLevels = levels;
  }

  private loadFromDisk(): void {
    if (!fs.existsSync(this.logFilePath)) {
      this.entries = [];
      return;
    }

    const content = fs.readFileSync(this.logFilePath, 'utf8');
    const lines = content
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0);

    const loaded: LogEntry[] = [];
    for (const line of lines) {
      try {
        const parsed = JSON.parse(line) as LogEntry;
        if (typeof parsed.index === 'number' && typeof parsed.hash === 'string') {
          loaded.push(parsed);
        }
      } catch {
        // Ignore corrupted trailing line
      }
    }

    loaded.sort((a, b) => a.index - b.index);
    this.entries = loaded;
  }

  private appendEntryToDisk(entry: LogEntry): void {
    fs.appendFileSync(this.logFilePath, JSON.stringify(entry) + '\n', 'utf8');
  }

  private rewriteLogToDisk(): void {
    const serialized = this.entries.map((e) => JSON.stringify(e)).join('\n') + (this.entries.length > 0 ? '\n' : '');
    fs.writeFileSync(this.logFilePath, serialized, 'utf8');
  }
}