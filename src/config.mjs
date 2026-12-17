import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const DEFAULT_PORT = 18087;
export const DEFAULT_PROFILE_NAME = 'default';
const PROFILE_NAME_RE = /^[a-z0-9][a-z0-9._-]{0,31}$/i;

export function getConfigHome(env = process.env) {
  if (env.BW_AGENT_HOME) return path.resolve(env.BW_AGENT_HOME);
  const xdg = env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config');
  return path.join(xdg, 'bw-agent');
}

export function getProfilesDir(env = process.env) {
  return path.join(getConfigHome(env), 'profiles');
}

export function getRootConfigPath(env = process.env) {
  return path.join(getConfigHome(env), 'config.json');
}

export function validateProfileName(name) {
  if (typeof name !== 'string' || !PROFILE_NAME_RE.test(name)) {
    throw new Error(
      `Invalid profile name "${name}". Use 1-32 alphanumeric characters, dots, underscores, or hyphens.`,
    );
  }
  return name;
}

function checkedServer(value) {
  if (value === '') return value;
  const url = typeof value === 'string' && URL.canParse(value) ? new URL(value) : null;
  if (!url || !['http:', 'https:'].includes(url.protocol) || url.username || url.password ||
      value.includes('?') || value.includes('#')) {
    throw new Error('Expected an HTTP(S) server URL without credentials, query or fragment');
  }
  return value;
}

function readJsonIfExists(filePath) {
  if (!filePath || !fs.existsSync(filePath)) return null;
  return JSON.parse(fs.readFileSync(filePath, 'utf8'));
}

function writeJsonAtomic(filePath, data, mode = 0o600) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = `${filePath}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2) + '\n', { mode });
  fs.renameSync(tmp, filePath);
}

export function readRootConfig(env = process.env) {
  return readJsonIfExists(getRootConfigPath(env)) || {};
}

export function getProfilePath(name, env = process.env) {
  validateProfileName(name);
  const dir = getProfilesDir(env);
  const file = `${name}.json`;
  if (fs.existsSync(dir) && fs.readdirSync(dir).some(f => f !== file && f.toLowerCase() === file.toLowerCase())) {
    throw new Error('Profile name differs only in case from an existing profile');
  }
  return path.join(dir, file);
}

export function listProfiles(env = process.env) {
  const dir = getProfilesDir(env);
  if (!fs.existsSync(dir)) return [];
  const root = readRootConfig(env);
  const files = fs.readdirSync(dir).filter((f) => f.endsWith('.json')).sort();
  return files.map((file) => {
    const name = file.slice(0, -5);
    const raw = readJsonIfExists(path.join(dir, file)) || {};
    return normalizeProfileRecord(name, raw, env, {
      isDefault: root.defaultProfile === name,
      configPath: path.join(dir, file),
    });
  });
}

export function allocateNextPort(env = process.env, startPort = DEFAULT_PORT) {
  const used = new Set(listProfiles(env).map((p) => Number(p.port)).filter(Boolean));
  let port = startPort;
  while (used.has(port)) port += 1;
  return port;
}

export function defaultBwDataDir(name, env = process.env) {
  validateProfileName(name);
  return path.join(getConfigHome(env), 'bw-data', name);
}

function normalizeProfileRecord(name, raw, env, { isDefault = false, configPath = null } = {}) {
  const defaultPrefix = `io.github.bw-agent.${name}`;
  return {
    name,
    isDefault,
    configPath,
    serverUrl: checkedServer(raw.serverUrl ?? raw.server_url ?? ''),
    email: raw.email || raw.account_email || '',
    port: Number(raw.port || DEFAULT_PORT),
    keychainService: raw.keychainService || raw.keychain_service || defaultPrefix,
    launchdLabel: raw.launchdLabel || raw.launchd_label || `${defaultPrefix}.serve`,
    // Null means use Bitwarden CLI's default appdata directory (useful for adopting an existing setup).
    bwDataDir: raw.bwDataDir === null ? null : (raw.bwDataDir || raw.bw_data_dir || defaultBwDataDir(name, env)),
    profileItemId: raw.profileItemId || raw.profile_item_id || null,
    sensitiveItemId: raw.sensitiveItemId || raw.sensitive_item_id || null,
  };
}

export function resolveProfile(explicitName = null, env = process.env) {
  const root = readRootConfig(env);
  const legacyFile = env.BW_AGENT_CONFIG_FILE || env.VW_CONFIG_FILE || null;

  let name = explicitName ?? env.BW_AGENT_PROFILE ??
    (Object.hasOwn(root, 'defaultProfile') ? validateProfileName(root.defaultProfile) : null);
  let implicit = false;
  if (name === null) {
    const existing = listProfiles(env);
    if (existing.length > 0) {
      name = existing.find((p) => p.name === DEFAULT_PROFILE_NAME)?.name || existing[0].name;
    } else {
      implicit = true;
      name = DEFAULT_PROFILE_NAME;
    }
  } else {
    validateProfileName(name);
  }

  const profileFile = getProfilePath(name, env);
  let raw = readJsonIfExists(profileFile);
  let configPath = raw ? profileFile : null;

  if (implicit && !raw && legacyFile) {
    raw = readJsonIfExists(legacyFile);
    configPath = raw ? legacyFile : null;
  }

  if (!raw && !(implicit && !legacyFile && (env.BW_AGENT_PORT || env.VW_PORT))) {
    throw new Error('Profile unavailable. Run init first');
  }
  const base = normalizeProfileRecord(name, raw || {}, env, {
    isDefault: root.defaultProfile === name,
    configPath,
  });

  // Explicit environment overrides (supports both BW_AGENT_* and legacy VW_* variables).
  const envPort = env.BW_AGENT_PORT || env.VW_PORT;
  const envServer = env.BW_AGENT_SERVER_URL || env.VW_SERVER_URL;
  const envEmail = env.BW_AGENT_EMAIL || env.VW_EMAIL;
  const envKeychain = env.BW_AGENT_KEYCHAIN_PREFIX || env.VW_KEYCHAIN_PREFIX;
  const envLaunchd = env.BW_AGENT_LAUNCHD_LABEL || env.VW_LAUNCHD_LABEL;
  const envBwDataDir = env.BW_AGENT_BW_DATA_DIR || env.BITWARDENCLI_APPDATA_DIR;

  return {
    ...base,
    port: envPort ? Number(envPort) : base.port,
    serverUrl: checkedServer(envServer || base.serverUrl),
    email: envEmail || base.email,
    keychainService: envKeychain || base.keychainService,
    launchdLabel: envLaunchd || base.launchdLabel,
    bwDataDir: envBwDataDir !== undefined ? (envBwDataDir || null) : base.bwDataDir,
    exists: Boolean(raw),
  };
}

export function saveProfile(name, record, { setDefault = false, env = process.env } = {}) {
  validateProfileName(name);
  const filePath = getProfilePath(name, env);
  const existing = readJsonIfExists(filePath) || {};
  const merged = {
    serverUrl: checkedServer(record.serverUrl ?? existing.serverUrl ?? existing.server_url ?? ''),
    email: record.email ?? existing.email ?? '',
    port: Number(record.port ?? existing.port ?? allocateNextPort(env)),
    keychainService: record.keychainService ?? existing.keychainService ?? `io.github.bw-agent.${name}`,
    launchdLabel: record.launchdLabel ?? existing.launchdLabel ?? `io.github.bw-agent.${name}.serve`,
    bwDataDir: record.bwDataDir !== undefined
      ? record.bwDataDir
      : (existing.bwDataDir !== undefined ? existing.bwDataDir : defaultBwDataDir(name, env)),
    ...(record.profileItemId !== undefined
      ? (record.profileItemId ? { profileItemId: record.profileItemId } : {})
      : (existing.profileItemId ? { profileItemId: existing.profileItemId } : {})),
    ...(record.sensitiveItemId !== undefined
      ? (record.sensitiveItemId ? { sensitiveItemId: record.sensitiveItemId } : {})
      : (existing.sensitiveItemId ? { sensitiveItemId: existing.sensitiveItemId } : {})),
  };
  checkedServer(env.BW_AGENT_SERVER_URL || env.VW_SERVER_URL || '');
  writeJsonAtomic(filePath, merged, 0o600);

  const rootPath = getRootConfigPath(env);
  const root = readRootConfig(env);
  if (setDefault || !root.defaultProfile) {
    writeJsonAtomic(rootPath, { ...root, defaultProfile: name }, 0o600);
  }
  return resolveProfile(name, env);
}
