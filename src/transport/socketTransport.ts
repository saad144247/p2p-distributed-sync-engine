import * as net from 'node:net';
import { EventEmitter } from 'node:events';
import {
  PeerIdentity,
  SignedEnvelope,
  createSignedEnvelope,
  verifySignedEnvelope,
} from '../crypto/cryptoEngine';

export interface HandshakePayload {
  nodeId: string;
  nodeName: string;
  tcpPort: number;
  udpPort: number;
  capabilities: string[];
}

export interface TransportPeerSession {
  peerNodeId: string;
  peerNodeName: string;
  peerSigningPublicKeyPem: string;
  peerDhPublicKeyPem: string;
  remoteHost: string;
  remoteTcpPort: number;
  remoteUdpPort: number;
  authenticated: boolean;
}

export interface TransportOptions {
  identity: PeerIdentity;
  nodeName: string;
  bindHost: string;
  tcpPort: number;
  udpPort: number;
}

export class SocketTransportLayer extends EventEmitter {
  private readonly options: TransportOptions;
  private server: net.Server | null = null;
  private actualTcpPort = 0;
  private actualUdpPort = 0;
  private readonly socketsByPeerId = new Map<string, net.Socket>();
  private readonly sessionsByPeerId = new Map<string, TransportPeerSession>();
  private readonly socketBuffers = new WeakMap<net.Socket, string>();
  private running = false;

  constructor(options: TransportOptions) {
    super();
    this.options = options;
    this.actualTcpPort = options.tcpPort;
    this.actualUdpPort = options.udpPort;
  }

  public getTcpPort(): number {
    return this.actualTcpPort;
  }

  public setUdpPort(udpPort: number): void {
    this.actualUdpPort = udpPort;
  }

  public getConnectedPeerIds(): string[] {
    return Array.from(this.sessionsByPeerId.keys());
  }

  public getSession(peerNodeId: string): TransportPeerSession | undefined {
    return this.sessionsByPeerId.get(peerNodeId);
  }

  public async start(): Promise<number> {
    if (this.running) return this.actualTcpPort;
    this.running = true;

    return new Promise<number>((resolve, reject) => {
      const server = net.createServer((socket) => {
        this.attachSocketHandlers(socket, false);
      });

      this.server = server;

      server.on('error', (err) => {
        this.emit('error', err);
        if (this.actualTcpPort === 0) {
          reject(err);
        }
      });

      server.listen(this.options.tcpPort, this.options.bindHost, () => {
        const addr = server.address();
        if (addr && typeof addr === 'object') {
          this.actualTcpPort = addr.port;
        }
        resolve(this.actualTcpPort);
      });
    });
  }

  public async stop(): Promise<void> {
    this.running = false;

    for (const socket of this.socketsByPeerId.values()) {
      socket.destroy();
    }
    this.socketsByPeerId.clear();
    this.sessionsByPeerId.clear();

    if (this.server) {
      const srv = this.server;
      this.server = null;
      await new Promise<void>((resolve) => {
        srv.close(() => resolve());
      });
    }
  }

  public async connectToPeer(host: string, tcpPort: number): Promise<TransportPeerSession> {
    const existing = Array.from(this.sessionsByPeerId.values()).find(
      (s) => s.remoteHost === host && s.remoteTcpPort === tcpPort
    );
    if (existing && existing.authenticated) {
      return existing;
    }

    return new Promise<TransportPeerSession>((resolve, reject) => {
      const socket = net.createConnection({ host, port: tcpPort });
      let settled = false;

      const onAuth = (session: TransportPeerSession) => {
        if (
          !settled &&
          ((session.remoteHost === host && session.remoteTcpPort === tcpPort) ||
            this.socketsByPeerId.get(session.peerNodeId) === socket)
        ) {
          settled = true;
          cleanup();
          resolve(session);
        }
      };

      const onError = (err: Error) => {
        if (!settled) {
          settled = true;
          cleanup();
          reject(err);
        }
      };

      const cleanup = () => {
        this.off('peer:authenticated', onAuth);
        socket.off('error', onError);
      };

      this.on('peer:authenticated', onAuth);
      socket.once('error', onError);

      this.attachSocketHandlers(socket, true);
    });
  }

  public sendEnvelopeToPeer(peerNodeId: string, envelope: SignedEnvelope): boolean {
    const socket = this.socketsByPeerId.get(peerNodeId);
    if (!socket || socket.destroyed || !socket.writable) {
      return false;
    }
    const line = JSON.stringify(envelope) + '\n';
    socket.write(line, 'utf8');
    return true;
  }

  public broadcastEnvelope(envelope: SignedEnvelope): number {
    let sentCount = 0;
    for (const peerNodeId of this.socketsByPeerId.keys()) {
      if (this.sendEnvelopeToPeer(peerNodeId, envelope)) {
        sentCount += 1;
      }
    }
    return sentCount;
  }

  private attachSocketHandlers(socket: net.Socket, isInitiator: boolean): void {
    this.socketBuffers.set(socket, '');

    socket.on('connect', () => {
      if (isInitiator) {
        this.sendHandshake(socket);
      }
    });

    if (!isInitiator) {
      this.sendHandshake(socket);
    }

    socket.on('data', (chunk: Buffer) => {
      const prev = this.socketBuffers.get(socket) ?? '';
      const combined = prev + chunk.toString('utf8');
      const parts = combined.split('\n');
      const remainder = parts.pop() ?? '';
      this.socketBuffers.set(socket, remainder);

      for (const rawLine of parts) {
        const trimmed = rawLine.trim();
        if (!trimmed) continue;
        this.handleIncomingLine(socket, trimmed);
      }
    });

    socket.on('close', () => {
      for (const [peerId, sock] of this.socketsByPeerId.entries()) {
        if (sock === socket) {
          this.socketsByPeerId.delete(peerId);
          const session = this.sessionsByPeerId.get(peerId);
          this.sessionsByPeerId.delete(peerId);
          this.emit('peer:disconnected', { peerNodeId: peerId, session });
        }
      }
    });

    socket.on('error', (err) => {
      this.emit('socket:error', { error: err, remoteAddress: socket.remoteAddress });
    });
  }

  private sendHandshake(socket: net.Socket): void {
    if (socket.destroyed || !socket.writable) return;
    const handshakePayload: HandshakePayload = {
      nodeId: this.options.identity.nodeId,
      nodeName: this.options.nodeName,
      tcpPort: this.actualTcpPort,
      udpPort: this.actualUdpPort,
      capabilities: ['ed25519-auth', 'x25519-aes256gcm', 'merkle-log-sync'],
    };
    const envelope = createSignedEnvelope(this.options.identity, 'HANDSHAKE', handshakePayload);
    socket.write(JSON.stringify(envelope) + '\n', 'utf8');
  }

  private handleIncomingLine(socket: net.Socket, rawJson: string): void {
    let envelope: SignedEnvelope;
    try {
      envelope = JSON.parse(rawJson) as SignedEnvelope;
    } catch {
      return;
    }

    const verification = verifySignedEnvelope(envelope);
    if (!verification.valid) {
      this.emit('security:invalid_envelope', {
        senderNodeId: envelope.senderNodeId,
        reason: verification.reason,
      });
      return;
    }

    if (envelope.senderNodeId === this.options.identity.nodeId) {
      return;
    }

    if (envelope.payloadType === 'HANDSHAKE') {
      const hs = envelope.payload as HandshakePayload;
      const remoteHost = socket.remoteAddress || this.options.bindHost;
      const session: TransportPeerSession = {
        peerNodeId: envelope.senderNodeId,
        peerNodeName: hs.nodeName || envelope.senderNodeId.slice(0, 8),
        peerSigningPublicKeyPem: envelope.senderSigningPublicKeyPem,
        peerDhPublicKeyPem: envelope.senderDhPublicKeyPem,
        remoteHost,
        remoteTcpPort: hs.tcpPort,
        remoteUdpPort: hs.udpPort,
        authenticated: true,
      };

      this.socketsByPeerId.set(envelope.senderNodeId, socket);
      this.sessionsByPeerId.set(envelope.senderNodeId, session);
      this.emit('peer:authenticated', session);
      return;
    }

    const session = this.sessionsByPeerId.get(envelope.senderNodeId);
    if (!session || !session.authenticated) {
      this.emit('security:unauthenticated_message', { senderNodeId: envelope.senderNodeId });
      return;
    }

    this.emit('envelope:received', {
      session,
      envelope,
    });
  }
}