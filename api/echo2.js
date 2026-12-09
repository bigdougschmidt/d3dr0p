// TRIAL ONLY: the same relay on the Node.js runtime.
import { createRelay } from '../server/relay.js';

export default { fetch: createRelay({ upstream: 'https://oimwabxttqbbxvsujssd.supabase.co/functions/v1/echo-trial/v1' }) };
