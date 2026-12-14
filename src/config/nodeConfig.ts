import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';

export interface BootstrapPeerConfig {
  nodeId: string;
  host: string;
  tcpPort: number;
  udpPort: number;
}

export interface NodeConfig {
  nodeName: string;
  bindHost: string;
  tcpPort: number;
  udpPort: number;
  multicastAddress: string;
  multicastPort: number;
  enableMulticast: boolean;
  dataDir: string;
  chunkSizeBytes: number;
  heartbeatIntervalMs: number;
  peerExpiryMs: number;
  bootstrapPeers: BootstrapPeerConfig[];
}

export const DEFAULT_CONFIG: NodeConfig = {
  nodeName: `peer-${os.hostname().toLowerCase().replace(/[^a-z0-9-]/g, '')}-${process.pid}`,
  bindHost: '127.0.0.1',
  tcpPort: 0,
  udpPort: 0,
  multicastAddress: '239.255.77.12',
  multicastPort: 47712,
  enableMulticast: true,
  dataDir: path.join(os.tmpdir(), 'p2p-sync-engine-data'),
  chunkSizeBytes: 16384,
  heartbeatIntervalMs: 3000,
  peerExpiryMs: 15000,
  bootstrapPeers: [],
};

export interface CliArgOverrides {
  configPath?: string;
  nodeName?: string;
  host?: string;
  tcpPort?: number;
  udpPort?: number;
  dataDir?: string;
  noMulticast?: boolean;
  peers?: string[];
  noninteractive?: boolean;
}

export function parseBootstrapSpec(spec: string): BootstrapPeerConfig {
  // Format: [nodeId@]host:tcpPort[:udpPort]
  let nodeId = 'unknown';
  let remainder = spec.trim();

  const atIndex = remainder.indexOf('@');
  if (atIndex !== -1) {
    nodeId = remainder.slice(0, atIndex).trim() || 'unknown';
    remainder = remainder.slice(atIndex + 1).trim();
  }

  const parts = remainder.split(':');
  if (parts.length < 2) {
    throw new Error(`Invalid bootstrap peer specification "${spec}". Expected [nodeId@]host:tcpPort[:udpPort].`);
  }

  const host = parts[0].trim();
  const tcpPort = Number.parseInt(parts[1], 10);
  const udpPort = parts[2] !== undefined ? Number.parseInt(parts[2], 10) : tcpPort;

  if (!host || Number.isNaN(tcpPort) || tcpPort < 0 || tcpPort > 65535) {
    throw new Error(`Invalid TCP port in bootstrap peer specification "${spec}".`);
  }
  if (Number.isNaN(udpPort) || udpPort < 0 || udpPort > 65535) {
    throw new Error(`Invalid UDP port in bootstrap peer specification "${spec}".`);
  }

  return { nodeId, host, tcpPort, udpPort };
}

export function parseCliArgs(argv: string[]): CliArgOverrides {
  const overrides: CliArgOverrides = { peers: [] };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const next = argv[i + 1];

    switch (arg) {
      case '--config':
      case '-c':
        if (!next) throw new Error(`${arg} requires a file path argument.`);
        overrides.configPath = next;
        i += 1;
        break;
      case '--name':
      case '-n':
        if (!next) throw new Error(`${arg} requires a node name.`);
        overrides.nodeName = next;
        i += 1;
        break;
      case '--host':
      case '-h':
        if (!next) throw new Error(`${arg} requires a bind host.`);
        overrides.host = next;
        i += 1;
        break;
      case '--tcp-port':
      case '-t':
        if (!next) throw new Error(`${arg} requires a TCP port.`);
        overrides.tcpPort = Number.parseInt(next, 10);
        if (Number.isNaN(overrides.tcpPort) || overrides.tcpPort < 0 || overrides.tcpPort > 65535) {
          throw new Error(`Invalid TCP port: ${next}`);
        }
        i += 1;
        break;
      case '--udp-port':
      case '-u':
        if (!next) throw new Error(`${arg} requires a UDP port.`);
        overrides.udpPort = Number.parseInt(next, 10);
        if (Number.isNaN(overrides.udpPort) || overrides.udpPort < 0 || overrides.udpPort > 65535) {
          throw new Error(`Invalid UDP port: ${next}`);
        }
        i += 1;
        break;
      case '--data-dir':
      case '-d':
        if (!next) throw new Error(`${arg} requires a directory path.`);
        overrides.dataDir = next;
        i += 1;
        break;
      case '--peer':
      case '-p':
        if (!next) throw new Error(`${arg} requires a peer endpoint.`);
        overrides.peers?.push(parseBootstrapSpec(next).host + ':' + parseBootstrapSpec(next).tcpPort + ':' + parseBootstrapSpec(next).udpPort);
        i += 1;
        break;
      case '--no-multicast':
        overrides.noMulticast = true;
        break;
      case '--noninteractive':
        overrides.noninteractive = true;
        break;
      default:
        break;
    }
  }

  return overrides;
}

export function loadNodeConfig(argv: string[] = []): NodeConfig {
  const overrides = parseCliArgs(argv);
  let fileConfig: Partial<NodeConfig> = {};

  if (overrides.configPath) {
    const resolvedPath = path.resolve(overrides.configPath);
    if (!fs.existsSync(resolvedPath)) {
      throw new Error(`Configuration file not found at: ${resolvedPath}`);
    }
    const rawContent = fs.readFileSync(resolvedPath, 'utf8');
    const parsed = JSON.parse(rawContent) as Partial<NodeConfig>;
    fileConfig = parsed;
  }

  const parsedOverridePeers: BootstrapPeerConfig[] = (overrides.peers ?? []).map((spec) =>
    parseBootstrapSpec(spec)
  );

  const mergedBootstrapPeers: BootstrapPeerConfig[] = [
    ...(Array.isArray(fileConfig.bootstrapPeers) ? fileConfig.bootstrapPeers : []),
    ...parsedOverridePeers,
  ];

  const config: NodeConfig = {
    ...DEFAULT_CONFIG,
    ...fileConfig,
    nodeName: overrides.nodeName ?? fileConfig.nodeName ?? DEFAULT_CONFIG.nodeName,
    bindHost: overrides.host ?? fileConfig.bindHost ?? DEFAULT_CONFIG.bindHost,
    tcpPort: overrides.tcpPort ?? fileConfig.tcpPort ?? DEFAULT_CONFIG.tcpPort,
    udpPort: overrides.udpPort ?? fileConfig.udpPort ?? DEFAULT_CONFIG.udpPort,
    dataDir: overrides.dataDir ?? fileConfig.dataDir ?? DEFAULT_CONFIG.dataDir,
    enableMulticast:
      overrides.noMulticast !== undefined
        ? !overrides.noMulticast
        : fileConfig.enableMulticast ?? DEFAULT_CONFIG.enableMulticast,
    bootstrapPeers: mergedBootstrapPeers,
  };

  if (config.chunkSizeBytes <= 0 || !Number.isFinite(config.chunkSizeBytes)) {
    throw new Error('chunkSizeBytes must be a positive number.');
  }

  fs.mkdirSync(config.dataDir, { recursive: true });
  return config;
}