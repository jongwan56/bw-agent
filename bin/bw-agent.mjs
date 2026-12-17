#!/usr/bin/env node
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const binary = new URL(process.platform === 'win32' ? '../native/bw-agent.exe' : '../native/bw-agent', import.meta.url);
const child = spawn(fileURLToPath(binary), process.argv.slice(2), { stdio: 'inherit' });
for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => child.kill(signal));
child.on('error', err => {
  console.error(`bw-agent: could not start native executable (${err.code}). Run npm run build.`);
  process.exitCode = 1;
});
child.on('close', (code, signal) => {
  process.exitCode = code ?? (signal === 'SIGINT' ? 130 : 1);
});
