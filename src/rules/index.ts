import type { Rule } from '../types.js';
import { rules as commandInjection } from './command-injection.js';
import { rules as config } from './config.js';
import { rules as pathTraversal } from './path-traversal.js';
import { rules as permissions } from './permissions.js';
import { rules as secrets } from './secrets.js';
import { rules as supplyChain } from './supply-chain.js';
import { rules as toolPoisoning } from './tool-poisoning.js';

export const allRules: Rule[] = [
  ...toolPoisoning,
  ...commandInjection,
  ...pathTraversal,
  ...secrets,
  ...permissions,
  ...supplyChain,
  ...config,
];
