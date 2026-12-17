import { createRequire } from 'node:module';

export default createRequire(import.meta.url)('../native/core.node');
