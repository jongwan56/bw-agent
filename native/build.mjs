import { execFileSync } from 'node:child_process';
import { copyFileSync, renameSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const cwd = fileURLToPath(new URL('../', import.meta.url));
const messages = execFileSync('cargo', [
  'build', '--workspace', '--release', '--locked', '--message-format=json-render-diagnostics',
], { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'], maxBuffer: 16 * 1024 * 1024 });
const results = messages.trim().split('\n').map(line => JSON.parse(line))
  .filter(m => m.reason === 'compiler-artifact');

function install(source, name) {
  if (!source) throw new Error(`Missing build artifact for ${name}`);
  const target = new URL(name, import.meta.url);
  const temp = new URL(`./.build-${process.pid}`, import.meta.url);
  copyFileSync(source, temp);
  renameSync(temp, target);
}

const lib = results.find(m => m.target.name === 'bw_agent_node' && m.target.kind.includes('cdylib'));
install(lib?.filenames.find(name => /\.(so|dll|dylib)$/.test(name)), 'core.node');
install(results.find(m => m.target.name === 'bw-agent' && m.executable)?.executable,
  process.platform === 'win32' ? 'bw-agent.exe' : 'bw-agent');
