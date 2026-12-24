import type { ModuleRegistration } from '../registry';
import { modulesA } from './catA';
import { modulesB } from './catB';
import { modulesC } from './catC';
import { modulesD } from './catD';
import { modulesG } from './catG';
import { modulesJ } from './catJ';
import { modulesK } from './catK';
import { modulesL } from './catL';
import { domXssModule, modulesBrowser } from './browserChecks';

// All 33 automatic check ids from catalog/checks.json are covered by 32
// module definitions: F5 and K1 share one DOM XSS implementation registered
// with two ids. The registry gate in buildRegistry counts check ids, not
// definitions, and verifies coverage against the catalog at startup.
export const ALL_MODULES: ModuleRegistration[] = [
  ...modulesA,
  ...modulesB,
  ...modulesC,
  ...modulesD,
  ...modulesG,
  ...modulesJ,
  domXssModule,
  ...modulesK,
  ...modulesBrowser,
  ...modulesL,
];
