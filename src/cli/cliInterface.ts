import * as readline from 'node:readline';
import { P2PNode } from '../node/p2pNode';
import { parseBootstrapSpec } from '../config/nodeConfig';

export class P2PCliInterface {
  private readonly node: P2PNode;
  private rl: readline.Interface | null = null;
  private onExitCallback?: () => Promise<void> | void;

  constructor(node: P2PNode, onExit?: () => Promise<void> | void) {
    this.node = node;
    this.onExitCallback = onExit;
  }

  public start(): void {
    this.printBanner();

    this.node.on('peer:discovered', (peer) => {
      this.logLine(`[DISCOVERY] Discovered peer ${peer.nodeId.slice(0, 12)} (${peer.nodeName}) at ${peer.host}:${peer.tcpPort} (UDP ${peer.udpPort})`);
    });

    this.node.on('peer:authenticated', (session) => {
      this.logLine(`[HANDSHAKE] Authenticated TCP session with ${session.peerNodeId.slice(0, 12)} (${session.peerNodeName})`);
    });

    this.node.on('chat:message', (msg) => {
      this.logLine(`[ENCRYPTED MSG] From ${msg.senderNodeId.slice(0, 12)}: ${msg.plaintext}`);
    });

    this.node.on('sync:state_vector', ({ peerNodeId, merkleRoot }) => {
      this.logLine(`[MERKLE SYNC] State vector exchanged with ${peerNodeId.slice(0, 12)} | Root: ${merkleRoot.slice(0, 16)}...`);
    });

    this.node.on('file:synced', (info) => {
      this.logLine(`[FILE SYNC] Reassembled & verified "${info.fileName}" (${info.sizeBytes} bytes) -> ${info.filePath}`);
    });

    this.rl = readline.createInterface({
      input: process.stdin,
      output: process.stdout,
      prompt: 'p2p> ',
    });

    this.rl.prompt();

    this.rl.on('line', async (line: string) => {
      await this.handleCommand(line.trim());
      if (this.rl) {
        this.rl.prompt();
      }
    });

    this.rl.on('close', async () => {
      if (this.onExitCallback) {
        await this.onExitCallback();
      }
    });
  }

  public stop(): void {
    if (this.rl) {
      this.rl.close();
      this.rl = null;
    }
  }

  public async handleCommand(input: string): Promise<void> {
    if (!input) return;

    if (input === '/help') {
      this.printHelp();
      return;
    }

    if (input === '/id') {
      this.logLine(`Node ID      : ${this.node.nodeId}`);
      this.logLine(`Node Name    : ${this.node.config.nodeName}`);
      this.logLine(`TCP Endpoint : ${this.node.config.bindHost}:${this.node.tcpPort}`);
      this.logLine(`UDP Endpoint : ${this.node.config.bindHost}:${this.node.udpPort}`);
      this.logLine(`Merkle Root  : ${this.node.logEngine.getMerkleRoot()}`);
      this.logLine(`Log Entries  : ${this.node.logEngine.getLength()}`);
      return;
    }

    if (input === '/peers') {
      const peers = this.node.getKnownPeers();
      if (peers.length === 0) {
        this.logLine('No known peers yet.');
        return;
      }
      for (const p of peers) {
        const connected = Boolean(this.node.transport.getSession(p.nodeId));
        this.logLine(
          ` - ${p.nodeId.slice(0, 12)} | ${p.nodeName} | ${p.host}:${p.tcpPort} (UDP ${p.udpPort}) | connected=${connected} | src=${p.source}`
        );
      }
      return;
    }

    if (input.startsWith('/connect ')) {
      const spec = input.slice('/connect '.length).trim();
      const parsed = parseBootstrapSpec(spec);
      const session = await this.node.connectToPeer(parsed.host, parsed.tcpPort);
      this.logLine(`Connected to ${session.peerNodeId.slice(0, 12)} (${session.peerNodeName}) at ${session.remoteHost}:${session.remoteTcpPort}`);
      return;
    }

    if (input.startsWith('/msg ')) {
      const rest = input.slice('/msg '.length).trim();
      const firstSpace = rest.indexOf(' ');
      if (firstSpace === -1) {
        this.logLine('Usage: /msg <peerNodeId> <message text>');
        return;
      }
      const recipientNodeId = rest.slice(0, firstSpace).trim();
      const plaintext = rest.slice(firstSpace + 1).trim();
      const result = this.node.sendEncryptedMessage(recipientNodeId, plaintext);
      this.logLine(
        `Sent encrypted message ${result.messageId.slice(0, 8)} (log #${result.logEntry.index}, direct=${result.deliveredDirect})`
      );
      return;
    }

    if (input.startsWith('/sync ')) {
      const filePath = input.slice('/sync '.length).trim();
      if (!filePath) {
        this.logLine('Usage: /sync <path-to-file>');
        return;
      }
      const summary = await this.node.syncFile(filePath);
      this.logLine(
        `Synced "${summary.fileName}" (${summary.fileSizeBytes} bytes, ${summary.totalChunks} chunks, sha256=${summary.fileSha256.slice(0, 12)}...)`
      );
      return;
    }

    if (input === '/log') {
      const entries = this.node.logEngine.getEntries();
      this.logLine(`Merkle Root: ${this.node.logEngine.getMerkleRoot()}`);
      for (const e of entries) {
        this.logLine(
          ` [${e.index}] kind=${e.kind} author=${e.authorNodeId.slice(0, 10)} hash=${e.hash.slice(0, 12)} prev=${e.prevHash.slice(0, 12)}`
        );
      }
      return;
    }

    if (input === '/quit' || input === '/exit') {
      this.stop();
      if (this.onExitCallback) {
        await this.onExitCallback();
      }
      return;
    }

    // Default broadcast to all connected peers using encrypted payloads per peer
    const connected = this.node.getConnectedPeers();
    if (connected.length === 0) {
      this.logLine('No connected peers. Use /connect <host:tcpPort> or /help.');
      return;
    }
    for (const peer of connected) {
      this.node.sendEncryptedMessage(peer.peerNodeId, input);
    }
  }

  private printBanner(): void {
    this.logLine('============================================================');
    this.logLine(' P2P Distributed Sync & Messaging Engine');
    this.logLine(` Node ID   : ${this.node.nodeId}`);
    this.logLine(` TCP / UDP : ${this.node.config.bindHost}:${this.node.tcpPort} / ${this.node.udpPort}`);
    this.logLine(' Type /help for available commands.');
    this.logLine('============================================================');
  }

  private printHelp(): void {
    this.logLine('Commands:');
    this.logLine('  /id                         Show node identity, ports, and Merkle root');
    this.logLine('  /peers                      List discovered and connected peers');
    this.logLine('  /connect <host:tcpPort>     Connect directly to a peer over TCP');
    this.logLine('  /msg <peerId> <text>        Send Ed25519-signed & X25519/AES-256-GCM encrypted message');
    this.logLine('  /sync <filePath>            Chunk and replicate a local file via append-only Merkle log');
    this.logLine('  /log                        Inspect append-only log entries and current Merkle root');
    this.logLine('  /quit                       Shut down node and exit');
    this.logLine('  <text>                      Send encrypted message to all currently connected peers');
  }

  private logLine(msg: string): void {
    if (this.rl) {
      readline.clearLine(process.stdout, 0);
      readline.cursorTo(process.stdout, 0);
      console.log(msg);
      this.rl.prompt(true);
    } else {
      console.log(msg);
    }
  }
}