// 서클 파이터 TURN 자격증명 발급용 Cloudflare Worker
// 설정해야 할 비밀 변수 (Settings > Variables and Secrets):
//   TURN_KEY_ID        : TURN 키의 Token ID
//   TURN_KEY_API_TOKEN : TURN 키의 API Token
const ALLOWED = ['https://jjunkong.github.io', 'https://raw.githack.com', 'https://claude.ai', 'https://claudeusercontent.com'];

export default {
  async fetch(req, env) {
    const origin = req.headers.get('Origin') || '';
    const ok = !origin || ALLOWED.some(a => origin === a || origin.endsWith('.claudeusercontent.com') || origin.endsWith('.claude.ai'));
    const cors = {
      'Access-Control-Allow-Origin': ok && origin ? origin : ALLOWED[0],
      'Access-Control-Allow-Methods': 'GET, OPTIONS',
      'Cache-Control': 'no-store',
    };
    if (req.method === 'OPTIONS') return new Response(null, { headers: cors });
    if (!ok) return new Response('forbidden', { status: 403, headers: cors });

    const r = await fetch(
      `https://rtc.live.cloudflare.com/v1/turn/keys/${env.TURN_KEY_ID}/credentials/generate-ice-servers`,
      {
        method: 'POST',
        headers: { Authorization: `Bearer ${env.TURN_KEY_API_TOKEN}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ ttl: 21600 }),
      }
    );
    if (!r.ok) return new Response('turn error ' + r.status, { status: 502, headers: cors });
    const data = await r.json();
    // 브라우저에서 막히는 53번 포트 주소는 뺀다
    const list = (Array.isArray(data.iceServers) ? data.iceServers : [data.iceServers]).map(s => ({
      ...s,
      urls: (Array.isArray(s.urls) ? s.urls : [s.urls]).filter(u => !/:53(\?|$)/.test(u)),
    }));
    return new Response(JSON.stringify({ iceServers: list }), {
      headers: { ...cors, 'Content-Type': 'application/json' },
    });
  },
};
