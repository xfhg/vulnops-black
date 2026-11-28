import { existsSync } from 'node:fs';

const candidates = process.platform === 'darwin'
  ? ['/Applications/Google Chrome.app/Contents/MacOS/Google Chrome']
  : process.platform === 'linux' ? ['/usr/bin/chromium', '/usr/bin/google-chrome'] : [];

export const browserExecutable = process.env.STAKE_BROWSER ?? candidates.find(path => existsSync(path));
