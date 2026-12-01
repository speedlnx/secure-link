import Fastify from 'fastify';
import helmet from '@fastify/helmet';
import rateLimit from '@fastify/rate-limit';
import fstatic from '@fastify/static';
import Redis from 'ioredis';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { fileURLToPath } from 'node:url';

const {
  REDIS_URL = 'redis://localhost:6379',
  PORT = 3000,
  CREATE_TOKEN = '',        // se valorizzato, la creazione richiede questo token
  TRUST_PROXY = '',         // true, false oppure IP/CIDR del reverse proxy
  MAX_VIEWS = 20,
  MAX_TTL = 604800          // 7 giorni
} = process.env;

const redis = new Redis(REDIS_URL);
// Lettura atomica: decrementa il contatore ed elimina il record all'ultimo utilizzo.
redis.defineCommand('reveal', {
  numberOfKeys: 1,
  lua: `
    local d = redis.call('HMGET', KEYS[1], 'ct', 'iv', 'salt')
    if not d[1] then return nil end
    local v = redis.call('HINCRBY', KEYS[1], 'v', -1)
    if v <= 0 then redis.call('DEL', KEYS[1]) end
    return { d[1], d[2], d[3], v }`
});

const tp = TRUST_PROXY.trim();
const trustProxy = tp === 'false' ? false : tp === 'true' || !tp ? true : tp;

const app = Fastify({ bodyLimit: 24 * 1024, trustProxy, logger: { level: 'warn' } });
const root = fileURLToPath(new URL('./public', import.meta.url));

await app.register(helmet, { referrerPolicy: { policy: 'no-referrer' }, hsts: { maxAge: 31536000 } });
await app.register(rateLimit, { max: 60, timeWindow: '1 minute' });
await app.register(fstatic, { root });
app.addHook('onSend', async (_req, reply) => { reply.header('Cache-Control', 'no-store'); });

const idParam = { schema: { params: { type: 'object', properties: { id: { type: 'string', pattern: '^[A-Za-z0-9_-]{22}$' } } } } };

app.get('/s/:id', idParam, (_req, reply) => reply.sendFile('index.html'));

app.post('/api/secrets', {
  schema: {
    body: {
      type: 'object',
      required: ['ct', 'iv', 'views', 'ttl'],
      additionalProperties: false,
      properties: {
        ct: { type: 'string', maxLength: 16000 },
        iv: { type: 'string', maxLength: 32 },
        salt: { type: 'string', maxLength: 64 },
        views: { type: 'integer', minimum: 1, maximum: Number(MAX_VIEWS) },
        ttl: { type: 'integer', minimum: 60, maximum: Number(MAX_TTL) }
      }
    }
  },
  config: { rateLimit: { max: 20, timeWindow: '1 minute' } }
}, async (req, reply) => {
  if (CREATE_TOKEN) {
    const a = Buffer.from(String(req.headers['x-token'] ?? ''));
    const b = Buffer.from(CREATE_TOKEN);
    if (a.length !== b.length || !timingSafeEqual(a, b)) return reply.code(401).send({ error: 'Token non valido' });
  }
  const { ct, iv, salt = '', views, ttl } = req.body;
  const id = randomBytes(16).toString('base64url');
  await redis.multi().hset(`s:${id}`, { ct, iv, salt, v: views }).expire(`s:${id}`, ttl).exec();
  return { id };
});

// Metadati: non consuma utilizzi (sicuro per scanner e anteprime).
app.get('/api/secrets/:id', idParam, async (req, reply) => {
  const [salt] = await redis.hmget(`s:${req.params.id}`, 'salt');
  if (salt === null) return reply.code(404).send({ error: 'not_found' });
  return { protected: salt !== '' };
});

// Rivelazione: richiede POST esplicito e consuma un utilizzo.
app.post('/api/secrets/:id/reveal', {
  ...idParam,
  config: { rateLimit: { max: 15, timeWindow: '1 minute' } }
}, async (req, reply) => {
  const r = await redis.reveal(`s:${req.params.id}`);
  if (!r) return reply.code(404).send({ error: 'not_found' });
  return { ct: r[0], iv: r[1], salt: r[2], remaining: Math.max(0, Number(r[3])) };
});

await app.listen({ host: '0.0.0.0', port: Number(PORT) });
