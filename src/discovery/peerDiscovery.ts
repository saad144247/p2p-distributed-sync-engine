import * as dgram from 'node:dgram';
import { EventEmitter } from 'node:events';
import {
  PeerIdentity,
  SignedEnvelope,
  createSignedEnvelope,
  sha256Hex,
  verifySignedEnvelope,
} from '../crypto/cryptoEngine';
import { BootstrapPeerConfig } from '../config/nodeConfig';

export interface PeerRecord {
  nodeId: string;
  nodeName: string;
  host: string;
  tcpPort: number;
  udpPort: number;
  signingPublicKeyPem: string;
  dhPublicKeyPem: string;
  lastSeen: number;
  source: 'multicast' | 'bootstrap' | 'dht-gossip' | 'handshake';
}

export interface DiscoveryBeaconPayload {
  type: 'ANNOUNCE' | 'FIND_NODE' | 'PEERS_RESPONSE';
  nodeName: string;
  host: string;
  tcpPort: number;
  udpPort: number;
  targetNodeId?: string;
  knownPeers?: Array<{
    nodeId: string;
    nodeName: string;
    host: string;
    tcpPort: number;
    udpPort: number;
    signingPublicKeyPem: string;
    dhPublicKeyPem: string;
  }>;
}

export interface PeerDiscoveryOptions {
  identity: PeerIdentity;
  nodeName: string;
  bindHost: string;
  udpPort: number;
  tcpPort: number;
  multicastAddress: string;
  multicastPort: number;
  enableMulticast: boolean;
  heartbeatIntervalMs: number;
  peerExpiryMs: number;
  bootstrapPeers: BootstrapPeerConfig[];
}

export function xorDistanceHex(idA: string, idB: string): string {
  const bufA = Buffer.from(idA.padEnd(40, '0'), 'hex');
  const bufB = Buffer.from(idB.padEnd(40, '0'), 'hex');
  const len = Math.max(bufA.length, bufB.length);
  const out = Buffer.alloc(len);
  for (let i = 0; i < len; i += 1) {
    out[i] = (bufA[i] ?? 0) ^ (bufB[i] ?? 0);
  }
  return out.toString('hex');
}

export class PeerDiscoveryService extends EventEmitter {
  private readonly options: PeerDiscoveryOptions;
  private socket: dgram.Socket | null = null;
  private actualUdpPort = 0;
  private actualTcpPort = 0;
  private readonly peers = new Map<string, PeerRecord>();
  private heartbeatTimer: NodeJS.Timeout | null = null;
  private pruneTimer: NodeJS.Timeout | null = null;
  private running = false;

  constructor(options: PeerDiscoveryOptions) {
    super();
    this.options = options;
    this.actualUdpPort = options.udpPort;
    this.actualTcpPort = options.tcpPort;
  }

  public setTcpPort(tcpPort: number): void {
    this.actualTcpPort = tcpPort;
  }

  public getUdpPort(): number {
    return this.actualUdpPort;
  }

  public getTcpPort(): number {
    return this.actualTcpPort;
  }

  public async start(): Promise<void> {
    if (this.running) return;
    this.running = true;

    await new Promise<void>((resolve, reject) => {
      const sock = dgram.createSocket({ type: 'udp4', reuseAddr: true });
      this.socket = sock;

      sock.on('error', (err) => {
        this.emit('error', err);
        if (this.actualUdpPort === 0) {
          reject(err);
        }
      });

      sock.on('message', (msg, rinfo) => {
        this.handleUdpPacket(msg, rinfo.address, rinfo.port);
      });

      sock.bind(this.options.udpPort, this.options.bindHost, () => {
        const addr = sock.address();
        this.actualUdpPort = addr.port;

        if (this.options.enableMulticast) {
          try {
            sock.addMembership(this.options.multicastAddress, this.options.bindHost);
            sock.setMulticastTTL(2);
            sock.setMulticastLoopback(true);
          } catch (err) {
            this.emit('error', err);
          }
        }

        resolve();
      });
    });

    this.heartbeatTimer = setInterval(() => {
      this.broadcastAnnounce();
      this.gossipFindNode();
    }, this.options.heartbeatIntervalMs);
    this.heartbeatTimer.unref();

    this.pruneTimer = setInterval(() => {
      this.pruneExpiredPeers();
    }, Math.max(1000, Math.floor(this.options.peerExpiryMs / 2)));
    this.pruneTimer.unref();

    this.broadcastAnnounce();
    for (const bp of this.options.bootstrapPeers) {
      this.probeBootstrapPeer(bp);
    }
  }

  public async stop(): Promise<void> {
    this.running = false;
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
    if (this.pruneTimer) {
      clearInterval(this.pruneTimer);
      this.pruneTimer = null;
    }
    if (this.socket) {
      const sock = this.socket;
      this.socket = null;
      await new Promise<void>((resolve) => {
        try {
          sock.close(() => resolve());
        } catch {
          resolve();
        }
      });
    }
  }

  public registerOrUpdatePeer(record: Omit<PeerRecord, 'lastSeen'>): PeerRecord {
    if (record.nodeId === this.options.identity.nodeId) {
      return {
        ...record,
        lastSeen: Date.now(),
      };
    }

    const existing = this.peers.get(record.nodeId);
    const updated: PeerRecord = {
      ...existing,
      ...record,
      lastSeen: Date.now(),
    };
    this.peers.set(record.nodeId, updated);

    if (!existing) {
      this.emit('peer:discovered', updated);
    } else {
      this.emit('peer:updated', updated);
    }

    return updated;
  }

  public getPeer(nodeId: string): PeerRecord | undefined {
    return this.peers.get(nodeId);
  }

  public getPeers(): PeerRecord[] {
    return Array.from(this.peers.values());
  }

  public getClosestPeers(targetId: string, count = 8): PeerRecord[] {
    return this.getPeers()
      .sort((a, b) => {
        const distA = xorDistanceHex(a.nodeId, targetId);
        const distB = xorDistanceHex(b.nodeId, targetId);
        return distA.localeCompare(distB);
      })
      .slice(0, count);
  }

  public probeBootstrapPeer(bp: BootstrapPeerConfig): void {
    const targetId =
      bp.nodeId && bp.nodeId !== 'unknown'
        ? bp.nodeId
        : sha256Hex(`${bp.host}:${bp.tcpPort}:${bp.udpPort}`).slice(0, 40);

    const payload: DiscoveryBeaconPayload = {
      type: 'FIND_NODE',
      nodeName: this.options.nodeName,
      host: this.options.bindHost,
      tcpPort: this.actualTcpPort,
      udpPort: this.actualUdpPort,
      targetNodeId: targetId,
    };

    const envelope = createSignedEnvelope(this.options.identity, 'DISCOVERY', payload);
    this.sendUdpJson(bp.host, bp.udpPort, envelope);
  }

  public broadcastAnnounce(): void {
    const payload: DiscoveryBeaconPayload = {
      type: 'ANNOUNCE',
      nodeName: this.options.nodeName,
      host: this.options.bindHost,
      tcpPort: this.actualTcpPort,
      udpPort: this.actualUdpPort,
      knownPeers: this.getPeers().slice(0, 16).map((p) => ({
        nodeId: p.nodeId,
        nodeName: p.nodeName,
        host: p.host,
        tcpPort: p.tcpPort,
        udpPort: p.udpPort,
        signingPublicKeyPem: p.signingPublicKeyPem,
        dhPublicKeyPem: p.dhPublicKeyPem,
      })),
    };

    const envelope = createSignedEnvelope(this.options.identity, 'DISCOVERY', payload);

    if (this.options.enableMulticast) {
      this.sendUdpJson(this.options.multicastAddress, this.options.multicastPort, envelope);
    }

    for (const peer of this.peers.values()) {
      this.sendUdpJson(peer.host, peer.udpPort, envelope);
    }
    for (const bp of this.options.bootstrapPeers) {
      this.sendUdpJson(bp.host, bp.udpPort, envelope);
    }
  }

  public gossipFindNode(targetNodeId?: string): void {
    const target = targetNodeId ?? this.options.identity.nodeId;
    const closest = this.getClosestPeers(target, 4);
    const payload: DiscoveryBeaconPayload = {
      type: 'FIND_NODE',
      nodeName: this.options.nodeName,
      host: this.options.bindHost,
      tcpPort: this.actualTcpPort,
      udpPort: this.actualUdpPort,
      targetNodeId: target,
    };
    const envelope = createSignedEnvelope(this.options.identity, 'DISCOVERY', payload);

    for (const peer of closest) {
      this.sendUdpJson(peer.host, peer.udpPort, envelope);
    }
  }

  private sendUdpJson(host: string, port: number, data: unknown): void {
    if (!this.socket || !this.running || port <= 0) return;
    const buf = Buffer.from(JSON.stringify(data), 'utf8');
    this.socket.send(buf, port, host, (err) => {
      if (err && this.running) {
        this.emit('error', err);
      }
    });
  }

  private handleUdpPacket(raw: Buffer, remoteHost: string, _remotePort: number): void {
    if (!this.running) return;

    let parsed: SignedEnvelope<DiscoveryBeaconPayload>;
    try {
      parsed = JSON.parse(raw.toString('utf8')) as SignedEnvelope<DiscoveryBeaconPayload>;
    } catch {
      return;
    }

    if (parsed.payloadType !== 'DISCOVERY') return;
    if (parsed.senderNodeId === this.options.identity.nodeId) return;

    const sigCheck = verifySignedEnvelope(parsed);
    if (!sigCheck.valid) {
      this.emit('discovery:invalid_beacon', { sender: parsed.senderNodeId, reason: sigCheck.reason });
      return;
    }

    const payload = parsed.payload;
    const peerHost = payload.host || remoteHost;

    if (payload.tcpPort > 0 && payload.udpPort > 0) {
      this.registerOrUpdatePeer({
        nodeId: parsed.senderNodeId,
        nodeName: payload.nodeName || parsed.senderNodeId.slice(0, 8),
        host: peerHost,
        tcpPort: payload.tcpPort,
        udpPort: payload.udpPort,
        signingPublicKeyPem: parsed.senderSigningPublicKeyPem,
        dhPublicKeyPem: parsed.senderDhPublicKeyPem,
        source: remoteHost === this.options.multicastAddress ? 'multicast' : 'dht-gossip',
      });
    }

    if (Array.isArray(payload.knownPeers)) {
      for (const kp of payload.knownPeers) {
        if (kp.nodeId && kp.nodeId !== this.options.identity.nodeId && !this.peers.has(kp.nodeId)) {
          this.registerOrUpdatePeer({
            nodeId: kp.nodeId,
            nodeName: kp.nodeName || kp.nodeId.slice(0, 8),
            host: kp.host,
            tcpPort: kp.tcpPort,
            udpPort: kp.udpPort,
            signingPublicKeyPem: kp.signingPublicKeyPem,
            dhPublicKeyPem: kp.dhPublicKeyPem,
            source: 'dht-gossip',
          });
        }
      }
    }

    if (payload.type === 'FIND_NODE') {
      const target = payload.targetNodeId ?? parsed.senderNodeId;
      const closest = this.getClosestPeers(target, 8).map((p) => ({
        nodeId: p.nodeId,
        nodeName: p.nodeName,
        host: p.host,
        tcpPort: p.tcpPort,
        udpPort: p.udpPort,
        signingPublicKeyPem: p.signingPublicKeyPem,
        dhPublicKeyPem: p.dhPublicKeyPem,
      }));

      const responsePayload: DiscoveryBeaconPayload = {
        type: 'PEERS_RESPONSE',
        nodeName: this.options.nodeName,
        host: this.options.bindHost,
        tcpPort: this.actualTcpPort,
        udpPort: this.actualUdpPort,
        targetNodeId: target,
        knownPeers: closest,
      };
      const responseEnvelope = createSignedEnvelope(
        this.options.identity,
        'DISCOVERY',
        responsePayload
      );
      this.sendUdpJson(peerHost, payload.udpPort, responseEnvelope);
    }
  }

  private pruneExpiredPeers(): void {
    const now = Date.now();
    for (const [nodeId, record] of this.peers.entries()) {
      if (now - record.lastSeen > this.options.peerExpiryMs) {
        this.peers.delete(nodeId);
        this.emit('peer:expired', record);
      }
    }
  }
}