import { createKeyclognito } from '../../src/keyclognito.mjs';
import { setup } from '../helpers.mjs';

if (process.env.PRETEND_PID_ONE) Object.defineProperty(process, 'pid', { value: 1 });
process.send?.('ready');
process.on('message', () => {
  try {
    const app = createKeyclognito(setup({ stateFile: process.env.STATE_FILE }));
    process.send?.('acquired');
    if (process.env.EXIT_NATURALLY) process.disconnect();
    else process.on('message', () => { app.close(); process.exit(0); });
  } catch (error) {
    process.send?.(`error:${error.message}`);
    process.disconnect();
  }
});
