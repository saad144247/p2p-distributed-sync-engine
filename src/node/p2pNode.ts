import * as fs from 'node:fs';
import * as path from 'node:path';
import { EventEmitter } from 'node:events';
import { NodeConfig } from '../config/nodeConfig';
import {
  EncryptedPayload,
  PeerIdentity,
  SignedEnvelope,
  createSignedEnvelope,
  decryptFromPeer,
  encryptForPeer,
  loadOrCreateIdentity,
  sha256Hex,
} from '../crypto/cryptoEngine';
import { PeerDiscoveryService, PeerRecord } from '../discovery/peerDiscovery';
import { LogEntry, MerkleLogEngine, StateVector } from '../log/merkleLogEngine';
import { SocketTransportLayer, TransportPeerSession } from '../transport/socketTransport';

export interface DirectChatMessagePayload {
  messageId: string;
  recipientNodeId: string;
  encrypted: EncryptedPayload;
}

export interface DecryptedChatMessage {
  messageId: string;
  senderNodeId: string;
  recipientNodeId: string;
  plaintext: string;
  timestamp: number;
  verifiedSignature: boolean;
}

export interface StateVectorExchangePayload {
  stateVector: StateVector;
}

export interface LogEntriesTransferPayload {
  entries: LogEntry[];
}

export interface FileSyncSummary {
  fileName: string;
  fileSizeBytes: number;
  fileSha256: string;
  totalChunks: number;
  chunkSizeBytes: number;
  appendedLogIndices: number[];
}

export class P2PNode extends EventEmitter {
  public readonly config: NodeConfig;
  public readonly identity: PeerIdentity;
  public readonly logEngine: MerkleLogEngine;
  public readonly transport: SocketTransportLayer;
  public readonly discovery: PeerDiscoveryService;

  private readonly seenMessageIds = new Set<string>();
  private readonly reassembledFiles = new Map<
    string,
    {
      fileName: string;
      fileSizeBytes: number;
      fileSha256: string;
      totalChunks: number;
      chunks: Map<number, Buffer>;
      writtenPath?: string;
    }
  >();
  private started = false;

  constructor(config: NodeConfig) {
    super();
    this.config = config;
    this.identity = loadOrCreateIdentity(path.join(config.dataDir, 'identity.json'));
    this.logEngine = new MerkleLogEngine(this.identity.nodeId, config.dataDir);

    this.transport = new SocketTransportLayer({
      identity: this.identity,
      nodeName: config.nodeName,
      bindHost: config.bindHost,
      tcpPort: config.tcpPort,
      udpPort: config.udpPort,
    });

    this.discovery = new PeerDiscoveryService({
      identity: this.identity,
      nodeName: config.nodeName,
      bindHost: config.bindHost,
      udpPort: config.udpPort,
      tcpPort: config.tcpPort,
      multicastAddress: config.multicastAddress,
      multicastPort: config.multicastPort,
      enableMulticast: config.enableMulticast,
      heartbeatIntervalMs: config.heartbeatIntervalMs,
      peerExpiryMs: config.peerExpiryMs,
      bootstrapPeers: config.bootstrapPeers,
    });

    this.wireEvents();
  }

  public get nodeId(): string {
    return this.identity.nodeId;
  }

  public get tcpPort(): number {
    return this.transport.getTcpPort();
  }

  public get udpPort(): number {
    return this.discovery.getUdpPort();
  }

  public async start(): Promise<void> {
    if (this.started) return;
    this.started = true;

    const boundTcpPort = await this.transport.start();
    this.discovery.setTcpPort(boundTcpPort);
    await this.discovery.start();
    this.transport.setUdpPort(this.discovery.getUdpPort());

    this.emit('node:started', {
      nodeId: this.nodeId,
      nodeName: this.config.nodeName,
      host: this.config.bindHost,
      tcpPort: this.tcpPort,
      udpPort: this.udpPort,
    });
  }

  public async stop(): Promise<void> {
    if (!this.started) return;
    this.started = false;

    await this.discovery.stop();
    await this.transport.stop();
    this.emit('node:stopped', { nodeId: this.nodeId });
  }

  public async connectToPeer(host: string, tcpPort: number): Promise<TransportPeerSession> {
    const session = await this.transport.connectToPeer(host, tcpPort);
    this.discovery.registerOrUpdatePeer({
      nodeId: session.peerNodeId,
      nodeName: session.peerNodeName,
      host: session.remoteHost,
      tcpPort: session.remoteTcpPort,
      udpPort: session.remoteUdpPort,
      signingPublicKeyPem: session.peerSigningPublicKeyPem,
      dhPublicKeyPem: session.peerDhPublicKeyPem,
      source: 'handshake',
    });
    this.sendStateVectorToPeer(session.peerNodeId);
    return session;
  }

  public getKnownPeers(): PeerRecord[] {
    return this.discovery.getPeers();
  }

  public getConnectedPeers(): TransportPeerSession[] {
    return this.transport
      .getConnectedPeerIds()
      .map((id) => this.transport.getSession(id))
      .filter((s): s is TransportPeerSession => Boolean(s));
  }

  public sendEncryptedMessage(recipientNodeId: string, plaintext: string): {
    messageId: string;
    logEntry: LogEntry;
    deliveredDirect: boolean;
  } {
    const peerRecord = this.discovery.getPeer(recipientNodeId);
    const session = this.transport.getSession(recipientNodeId);
    const recipientDhPublicKeyPem = session?.peerDhPublicKeyPem ?? peerRecord?.dhPublicKeyPem;

    if (!recipientDhPublicKeyPem) {
      throw new Error(
        `No X25519 public key known for recipient ${recipientNodeId}. Discover or connect to the peer first.`
      );
    }

    const messageId = sha256Hex(`${this.nodeId}:${recipientNodeId}:${Date.now()}:${Math.random()}`).slice(
      0,
      24
    );
    const encrypted = encryptForPeer(this.identity, recipientDhPublicKeyPem, plaintext);

    const payload: DirectChatMessagePayload = {
      messageId,
      recipientNodeId,
      encrypted,
    };

    const logEntry = this.logEngine.appendLocalEntry('CHAT_MESSAGE', JSON.stringify(payload), {
      messageId,
      recipientNodeId,
      algorithm: encrypted.algorithm,
    });

    const envelope = createSignedEnvelope(this.identity, 'DIRECT_CHAT', payload);
    const deliveredDirect = this.transport.sendEnvelopeToPeer(recipientNodeId, envelope);

    this.broadcastStateVector();

    return {
      messageId,
      logEntry,
      deliveredDirect,
    };
  }

  public async syncFile(filePath: string): Promise<FileSyncSummary> {
    const resolvedPath = path.resolve(filePath);
    if (!fs.existsSync(resolvedPath)) {
      throw new Error(`File not found for P2P sync: ${resolvedPath}`);
    }

    const fileBuffer = fs.readFileSync(resolvedPath);
    const fileName = path.basename(resolvedPath);
    const fileSha256 = sha256Hex(fileBuffer);
    const chunkSize = this.config.chunkSizeBytes;
    const totalChunks = Math.max(1, Math.ceil(fileBuffer.length / chunkSize));
    const appendedLogIndices: number[] = [];

    const metaEntry = this.logEngine.appendLocalEntry(
      'FILE_META',
      JSON.stringify({
        fileName,
        fileSizeBytes: fileBuffer.length,
        fileSha256,
        totalChunks,
        chunkSizeBytes: chunkSize,
      }),
      {
        fileName,
        fileSha256,
        totalChunks,
      }
    );
    appendedLogIndices.push(metaEntry.index);

    for (let chunkIndex = 0; chunkIndex < totalChunks; chunkIndex += 1) {
      const start = chunkIndex * chunkSize;
      const end = Math.min(start + chunkSize, fileBuffer.length);
      const slice = fileBuffer.subarray(start, end);
      const chunkHash = sha256Hex(slice);

      const chunkEntry = this.logEngine.appendLocalEntry('FILE_CHUNK', slice, {
        fileName,
        fileSha256,
        chunkIndex,
        totalChunks,
        chunkHash,
      });
      appendedLogIndices.push(chunkEntry.index);
    }

    this.broadcastStateVector();

    return {
      fileName,
      fileSizeBytes: fileBuffer.length,
      fileSha256,
      totalChunks,
      chunkSizeBytes: chunkSize,
      appendedLogIndices,
    };
  }

  public sendStateVectorToPeer(peerNodeId: string): boolean {
    const payload: StateVectorExchangePayload = {
      stateVector: this.logEngine.getStateVector(),
    };
    const envelope = createSignedEnvelope(this.identity, 'STATE_VECTOR', payload);
    return this.transport.sendEnvelopeToPeer(peerNodeId, envelope);
  }

  public broadcastStateVector(): void {
    const payload: StateVectorExchangePayload = {
      stateVector: this.logEngine.getStateVector(),
    };
    const envelope = createSignedEnvelope(this.identity, 'STATE_VECTOR', payload);
    this.transport.broadcastEnvelope(envelope);
  }

  public getDecryptedMessages(): DecryptedChatMessage[] {
    const messages: DecryptedChatMessage[] = [];
    for (const entry of this.logEngine.getEntries()) {
      if (entry.kind !== 'CHAT_MESSAGE') continue;
      const decrypted = this.tryDecryptLogEntry(entry);
      if (decrypted) {
        messages.push(decrypted);
      }
    }
    return messages;
  }

  public getReassembledFiles(): Array<{
    fileName: string;
    fileSha256: string;
    complete: boolean;
    receivedChunks: number;
    totalChunks: number;
    writtenPath?: string;
  }> {
    return Array.from(this.reassembledFiles.values()).map((f) => ({
      fileName: f.fileName,
      fileSha256: f.fileSha256,
      complete: f.chunks.size === f.totalChunks,
      receivedChunks: f.chunks.size,
      totalChunks: f.totalChunks,
      writtenPath: f.writtenPath,
    }));
  }

  private wireEvents(): void {
    this.discovery.on('peer:discovered', async (peer: PeerRecord) => {
      this.emit('peer:discovered', peer);
      if (this.started && !this.transport.getSession(peer.nodeId)) {
        try {
          await this.connectToPeer(peer.host, peer.tcpPort);
        } catch {
          // Will retry on next heartbeat
        }
      }
    });

    this.transport.on('peer:authenticated', (session: TransportPeerSession) => {
      this.discovery.registerOrUpdatePeer({
        nodeId: session.peerNodeId,
        nodeName: session.peerNodeName,
        host: session.remoteHost,
        tcpPort: session.remoteTcpPort,
        udpPort: session.remoteUdpPort,
        signingPublicKeyPem: session.peerSigningPublicKeyPem,
        dhPublicKeyPem: session.peerDhPublicKeyPem,
        source: 'handshake',
      });
      this.emit('peer:authenticated', session);
      this.sendStateVectorToPeer(session.peerNodeId);
    });

    this.transport.on(
      'envelope:received',
      ({ session, envelope }: { session: TransportPeerSession; envelope: SignedEnvelope }) => {
        if (envelope.payloadType === 'STATE_VECTOR') {
          this.handleStateVector(session, envelope.payload as StateVectorExchangePayload);
        } else if (envelope.payloadType === 'LOG_ENTRIES') {
          this.handleLogEntriesTransfer(session, envelope.payload as LogEntriesTransferPayload);
        } else if (envelope.payloadType === 'DIRECT_CHAT') {
          this.handleDirectChat(session, envelope.payload as DirectChatMessagePayload);
        }
      }
    );

    this.logEngine.on('entry:appended', (entry: LogEntry) => {
      this.processLogEntryForFiles(entry);
      this.emit('log:entry', entry);
    });

    this.logEngine.on('entry:replicated', (entry: LogEntry) => {
      this.processLogEntryForFiles(entry);
      this.emit('log:entry', entry);
    });
  }

  private handleStateVector(
    session: TransportPeerSession,
    payload: StateVectorExchangePayload
  ): void {
    const plan = this.logEngine.computeSyncPlan(payload.stateVector);

    if (plan.localIndicesToSend.length > 0) {
      const entriesToSend: LogEntry[] = [];
      for (const idx of plan.localIndicesToSend) {
        const entry = this.logEngine.getEntry(idx);
        if (entry) {
          entriesToSend.push(entry);
        }
      }

      if (entriesToSend.length > 0) {
        const transferPayload: LogEntriesTransferPayload = { entries: entriesToSend };
        const envelope = createSignedEnvelope(this.identity, 'LOG_ENTRIES', transferPayload);
        this.transport.sendEnvelopeToPeer(session.peerNodeId, envelope);
      }
    }

    if (plan.missingIndicesForRemote.length > 0) {
      this.sendStateVectorToPeer(session.peerNodeId);
    }

    this.emit('sync:state_vector', {
      peerNodeId: session.peerNodeId,
      plan,
      merkleRoot: this.logEngine.getMerkleRoot(),
    });
  }

  private handleLogEntriesTransfer(
    session: TransportPeerSession,
    payload: LogEntriesTransferPayload
  ): void {
    if (!Array.isArray(payload.entries)) return;

    const sorted = [...payload.entries].sort((a, b) => a.index - b.index);
    let anyAccepted = false;

    for (const entry of sorted) {
      const accepted = this.logEngine.ingestRemoteEntry(entry);
      if (accepted) {
        anyAccepted = true;
        if (entry.kind === 'CHAT_MESSAGE') {
          const decrypted = this.tryDecryptLogEntry(entry);
          if (decrypted && !this.seenMessageIds.has(decrypted.messageId)) {
            this.seenMessageIds.add(decrypted.messageId);
            this.emit('chat:message', decrypted);
          }
        }
      }
    }

    if (anyAccepted) {
      this.sendStateVectorToPeer(session.peerNodeId);
      this.emit('sync:entries_applied', {
        peerNodeId: session.peerNodeId,
        count: sorted.length,
        merkleRoot: this.logEngine.getMerkleRoot(),
      });
    }
  }

  private handleDirectChat(
    session: TransportPeerSession,
    payload: DirectChatMessagePayload
  ): void {
    if (!payload || !payload.encrypted || !payload.messageId) return;
    if (this.seenMessageIds.has(payload.messageId)) return;

    const peerRecord = this.discovery.getPeer(session.peerNodeId);
    const senderDhKey = payload.encrypted.ephemeralDhPublicKeyPem || session.peerDhPublicKeyPem || peerRecord?.dhPublicKeyPem;
    if (!senderDhKey) return;

    try {
      const plainBuf = decryptFromPeer(this.identity, senderDhKey, payload.encrypted);
      this.seenMessageIds.add(payload.messageId);
      const msg: DecryptedChatMessage = {
        messageId: payload.messageId,
        senderNodeId: session.peerNodeId,
        recipientNodeId: payload.recipientNodeId,
        plaintext: plainBuf.toString('utf8'),
        timestamp: Date.now(),
        verifiedSignature: true,
      };
      this.emit('chat:message', msg);
    } catch {
      // Message may be addressed to another peer in the network
    }
  }

  private tryDecryptLogEntry(entry: LogEntry): DecryptedChatMessage | null {
    try {
      const rawJson = Buffer.from(entry.dataBase64, 'base64').toString('utf8');
      const payload = JSON.parse(rawJson) as DirectChatMessagePayload;
      if (!payload.encrypted || !payload.messageId) return null;

      if (payload.recipientNodeId !== this.nodeId && entry.authorNodeId !== this.nodeId) {
        return null;
      }

      const peerRecord = this.discovery.getPeer(entry.authorNodeId);
      const senderDhKey = payload.encrypted.ephemeralDhPublicKeyPem || peerRecord?.dhPublicKeyPem;
      if (!senderDhKey) return null;

      const plainBuf = decryptFromPeer(this.identity, senderDhKey, payload.encrypted);
      return {
        messageId: payload.messageId,
        senderNodeId: entry.authorNodeId,
        recipientNodeId: payload.recipientNodeId,
        plaintext: plainBuf.toString('utf8'),
        timestamp: entry.timestamp,
        verifiedSignature: true,
      };
    } catch {
      return null;
    }
  }

  private processLogEntryForFiles(entry: LogEntry): void {
    if (entry.kind === 'FILE_META') {
      try {
        const meta = JSON.parse(Buffer.from(entry.dataBase64, 'base64').toString('utf8')) as {
          fileName: string;
          fileSizeBytes: number;
          fileSha256: string;
          totalChunks: number;
        };

        const existing = this.reassembledFiles.get(meta.fileSha256);
        if (!existing) {
          this.reassembledFiles.set(meta.fileSha256, {
            fileName: meta.fileName,
            fileSizeBytes: meta.fileSizeBytes,
            fileSha256: meta.fileSha256,
            totalChunks: meta.totalChunks,
            chunks: new Map<number, Buffer>(),
          });
        }
      } catch {
        // Ignore malformed metadata
      }
      return;
    }

    if (entry.kind === 'FILE_CHUNK' && entry.metadata) {
      const fileSha256 = String(entry.metadata.fileSha256 ?? '');
      const fileName = String(entry.metadata.fileName ?? 'synced-file.bin');
      const chunkIndex = Number(entry.metadata.chunkIndex);
      const totalChunks = Number(entry.metadata.totalChunks);
      const expectedChunkHash = String(entry.metadata.chunkHash ?? '');

      if (!fileSha256 || Number.isNaN(chunkIndex) || Number.isNaN(totalChunks)) return;

      const chunkBuf = Buffer.from(entry.dataBase64, 'base64');
      if (expectedChunkHash && sha256Hex(chunkBuf) !== expectedChunkHash) {
        return;
      }

      let record = this.reassembledFiles.get(fileSha256);
      if (!record) {
        record = {
          fileName,
          fileSizeBytes: 0,
          fileSha256,
          totalChunks,
          chunks: new Map<number, Buffer>(),
        };
        this.reassembledFiles.set(fileSha256, record);
      }

      record.chunks.set(chunkIndex, chunkBuf);

      if (record.chunks.size === record.totalChunks && !record.writtenPath) {
        const orderedParts: Buffer[] = [];
        for (let i = 0; i < record.totalChunks; i += 1) {
          const part = record.chunks.get(i);
          if (!part) return;
          orderedParts.push(part);
        }
        const fullBuffer = Buffer.concat(orderedParts);
        const computedSha256 = sha256Hex(fullBuffer);
        if (computedSha256 === record.fileSha256) {
          const syncedDir = path.join(this.config.dataDir, 'synced-files');
          fs.mkdirSync(syncedDir, { recursive: true });
          const outPath = path.join(syncedDir, `${record.fileSha256.slice(0, 8)}-${record.fileName}`);
          fs.writeFileSync(outPath, fullBuffer);
          record.writtenPath = outPath;
          this.emit('file:synced', {
            fileName: record.fileName,
            fileSha256: record.fileSha256,
            filePath: outPath,
            sizeBytes: fullBuffer.length,
          });
        }
      }
    }
  }
}