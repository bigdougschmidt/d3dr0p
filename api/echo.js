// TRIAL ONLY (never on main): the relay pointed at a function that shows which headers it receives.
import { createRelay } from '../server/relay.js';

export const config = { runtime: 'edge', regions: ['iad1'] };

export default createRelay({ upstream: 'https://oimwabxttqbbxvsujssd.supabase.co/functions/v1/echo-trial/v1' });
