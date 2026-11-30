/**
 * Deploy gate for the LGPD/GDPR controller kit (src/controller-kit/kit.ts), used by deploy-v9.ts.
 * Mainnet: DPO2U_CONTROLLER_KIT and DPO2U_DPO_PUBKEY are required and the kit must pass
 * checkKitForDeploy. Other networks: checked when both are set, a warning otherwise.
 * Only the DPO's public key is read here; the DPO's private key never reaches the server.
 */
import { checkKitForDeploy } from '../../src/controller-kit/kit.js';

export function controllerKitGate(repoRoot: string, network: string, contracts: string[], env: NodeJS.ProcessEnv): string {
  const dir = env.DPO2U_CONTROLLER_KIT?.trim(), pub = env.DPO2U_DPO_PUBKEY?.trim();
  if (!dir || !pub) {
    if (network === 'mainnet') throw new Error('mainnet deploy needs the DPO-signed controller kit: set DPO2U_CONTROLLER_KIT (kit directory) and DPO2U_DPO_PUBKEY (see docs/CONTROLLER-KIT.md)');
    return `not checked on ${network} (set DPO2U_CONTROLLER_KIT and DPO2U_DPO_PUBKEY to check it)`;
  }
  if (!/^[0-9a-fA-F]{64}$/.test(pub)) throw new Error('DPO2U_DPO_PUBKEY must be 32 bytes hex (Ed25519 public key)');
  const k = checkKitForDeploy(repoRoot, dir, pub, network, contracts);
  return `signed kit for ${k.controller.name} covers ${contracts.join(', ')}`;
}
