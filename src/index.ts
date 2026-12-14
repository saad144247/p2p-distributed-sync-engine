import { loadNodeConfig, parseCliArgs } from './config/nodeConfig';
import { P2PNode } from './node/p2pNode';
import { P2PCliInterface } from './cli/cliInterface';

export * from './config/nodeConfig';
export * from './crypto/cryptoEngine';
export * from './discovery/peerDiscovery';
export * from './log/merkleLogEngine';
export * from './transport/socketTransport';
export * from './node/p2pNode';
export * from './cli/cliInterface';

export async function runMain(argv: string[] = process.argv.slice(2)): Promise<P2PNode> {
  const cliFlags = parseCliArgs(argv);
  const config = loadNodeConfig(argv);
  const node = new P2PNode(config);

  const shutdown = async () => {
    await node.stop();
  };

  process.once('SIGINT', async () => {
    await shutdown();
    process.exit(0);
  });

  process.once('SIGTERM', async () => {
    await shutdown();
    process.exit(0);
  });

  await node.start();

  if (!cliFlags.noninteractive) {
    const cli = new P2PCliInterface(node, async () => {
      await shutdown();
      process.exit(0);
    });
    cli.start();
  }

  return node;
}

if (require.main === module) {
  runMain().catch((err: unknown) => {
    console.error('Fatal P2P node error:', err);
    process.exit(1);
  });
}