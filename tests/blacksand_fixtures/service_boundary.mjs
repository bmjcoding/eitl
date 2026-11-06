// Runs the actual accepted Blacksand service lifecycle. No substitute proxy.
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import readline from 'node:readline';
const [root, configPath, capabilityFile] = process.argv.slice(2);
const { parseServiceConfig } = await import(pathToFileURL(path.join(root, 'substrates/kubernetes/src/service-policy.ts')));
const { prepareService, issueEpoch, startService, revokeEpoch, serviceEvidence } = await import(pathToFileURL(path.join(root, 'substrates/kubernetes/src/service.ts')));
const config = parseServiceConfig(JSON.parse(fs.readFileSync(configPath, 'utf8')));
prepareService(config);
issueEpoch(config, capabilityFile, 900);
let service = await startService(config);
console.log(JSON.stringify({ port: service.status().port }));
for await (const command of readline.createInterface({ input: process.stdin })) {
  if (command === 'rotate') { issueEpoch(config, capabilityFile, 900); await service.refresh(); }
  else if (command === 'revoke') { revokeEpoch(config); await service.refresh(); }
  else if (command === 'restart') { await service.close(); service = await startService(config); }
  else if (command === 'close') { await service.close(); console.log(JSON.stringify({ complete: serviceEvidence(config).every(e => e.complete) })); break; }
  else { throw new Error('closed fixture command'); }
  console.log(JSON.stringify({ ready: true }));
}
await service.close();
