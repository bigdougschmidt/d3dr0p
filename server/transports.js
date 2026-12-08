// Notice transports. The message itself waits on the station, encrypted for
// its reader; what travels by text is only the notice that it is there. v1
// ships with "manual": the sender texts that notice themselves.
//
// To plug in a provider later:
//   1. add an adapter here with `relay: true` and an async `send({ to, body, env })`
//   2. set the D3_TRANSPORT secret on the Edge Function to its name
//   3. collect `phone_e164` for operatives (the column already exists)
// The client already calls POST /v1/transport/send when `transport` is not manual.

const manual = { name: 'manual', relay: false };

// Reference adapter, NOT exercised in v1 (no account, no test coverage).
// Needs D3_TWILIO_SID, D3_TWILIO_TOKEN and D3_TWILIO_FROM secrets.
const twilio = {
  name: 'twilio',
  relay: true,
  async send({ to, body, env }) {
    const { D3_TWILIO_SID: sid, D3_TWILIO_TOKEN: token, D3_TWILIO_FROM: from } = env;
    if (!sid || !token || !from) throw new Error('twilio transport is not configured');
    const res = await fetch(`https://api.twilio.com/2010-04-01/Accounts/${sid}/Messages.json`, {
      method: 'POST',
      headers: {
        authorization: `Basic ${btoa(`${sid}:${token}`)}`,
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ To: to, From: from, Body: body }),
    });
    if (!res.ok) throw new Error(`twilio rejected the message (${res.status})`);
  },
};

const registry = { manual, twilio };

export function getTransport(name) {
  return registry[name] ?? manual;
}
