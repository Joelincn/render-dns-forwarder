const http = require('node:http');
const http2 = require('node:http2');
const dnsPacket = require('dns-packet');

const UPSTREAM = 'https://dns11.quad9.net';
const UPSTREAM_PATH = '/dns-query';
const PORT = Number(process.env.PORT || 3000);
const EXPECTED_TOKEN = process.env.DNS_TOKEN || '';

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, X-DNS-Token',
};

const NO_STORE_HEADERS = {
  'Cache-Control': 'no-store, no-cache, must-revalidate, max-age=0',
  'CDN-Cache-Control': 'no-store',
  'Pragma': 'no-cache',
  'Expires': '0',
};

const TYPE_NUM = {
  A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16,
  AAAA: 28, SRV: 33, CAA: 257, HTTPS: 65, SVCB: 64, ANY: 255,
};

const RCODE_NUM = {
  NOERROR: 0, FORMERR: 1, SERVFAIL: 2, NXDOMAIN: 3,
  NOTIMP: 4, REFUSED: 5, YXDOMAIN: 6, YXRRSET: 7,
  NXRRSET: 8, NOTAUTH: 9, NOTZONE: 10,
};

function headers(extra = {}) {
  return {
    ...CORS_HEADERS,
    ...NO_STORE_HEADERS,
    ...extra,
  };
}

function sendJson(res, status, body) {
  const data = JSON.stringify(body);
  res.writeHead(status, headers({
    'Content-Type': 'application/dns-json; charset=utf-8',
    'Content-Length': Buffer.byteLength(data),
  }));
  res.end(data);
}

function sendBinary(res, status, buffer) {
  res.writeHead(status, headers({
    'Content-Type': 'application/dns-message',
    'Content-Length': buffer.length,
  }));
  res.end(buffer);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function doh(query) {
  return new Promise((resolve, reject) => {
    const client = http2.connect(UPSTREAM);
    const req = client.request({
      ':method': 'POST',
      ':path': UPSTREAM_PATH,
      'content-type': 'application/dns-message',
      'accept': 'application/dns-message',
      'content-length': query.length,
    });

    let status = 0;
    const chunks = [];

    req.on('response', (h) => { status = Number(h[':status'] || 0); });
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
      client.close();
      resolve({ status, body: Buffer.concat(chunks) });
    });
    req.on('error', (err) => {
      client.close();
      reject(err);
    });
    req.setTimeout(10000, () => req.destroy(new Error('upstream timeout')));
    req.end(query);
  });
}

function fqdn(name) {
  if (!name) return '.';
  return name.endsWith('.') ? name : name + '.';
}

function formatData(type, data) {
  switch (type) {
    case 'A':
    case 'AAAA':
      return String(data);
    case 'CNAME':
    case 'NS':
    case 'PTR':
      return fqdn(String(data));
    case 'TXT': {
      const arr = Array.isArray(data) ? data : [data];
      return arr.map((b) => '"' + Buffer.from(b).toString('utf8') + '"').join(' ');
    }
    case 'MX':
      return `${data.preference} ${fqdn(data.exchange)}`;
    case 'SOA':
      return `${fqdn(data.mname)} ${fqdn(data.rname)} ${data.serial} ${data.refresh} ${data.retry} ${data.expire} ${data.minimum}`;
    case 'SRV':
      return `${data.priority} ${data.weight} ${data.port} ${fqdn(data.target)}`;
    case 'CAA':
      return `${data.flags} ${data.tag} "${data.value}"`;
    default:
      return typeof data === 'string' ? data : JSON.stringify(data);
  }
}

function toJson(decoded) {
  return {
    Status: RCODE_NUM[decoded.rcode] ?? 2,
    TC: !!decoded.flag_tc,
    RD: !!decoded.flag_rd,
    RA: !!decoded.flag_ra,
    AD: !!decoded.flag_ad,
    CD: !!decoded.flag_cd,
    Question: (decoded.questions || []).map((q) => ({
      name: fqdn(q.name),
      type: TYPE_NUM[q.type] || 0,
    })),
    Answer: (decoded.answers || []).map((a) => ({
      name: fqdn(a.name),
      data: formatData(a.type, a.data),
      TTL: a.ttl,
      type: TYPE_NUM[a.type] || 0,
      class: 1,
    })),
    Extra: null,
  };
}

function buildQuery(name, type, ecs) {
  const questions = [{ type, name }];
  const additionals = [];

  if (ecs) {
    const [ip, prefixRaw] = String(ecs).split('/');
    const prefix = parseInt(prefixRaw, 10);
    const family = ip.includes(':') ? 2 : 1;
    const max = family === 2 ? 128 : 32;
    if (prefix >= 0 && prefix <= max) {
      additionals.push({
        type: 'OPT',
        name: '.',
        udpPayloadSize: 1232,
        flags: 0,
        options: [{
          code: 'CLIENT_SUBNET',
          family,
          sourcePrefixLength: prefix,
          scopePrefixLength: 0,
          ip,
        }],
      });
    }
  }

  return dnsPacket.encode({
    type: 'query',
    id: Math.floor(Math.random() * 65536),
    flags: dnsPacket.RECURSION_DESIRED,
    questions,
    additionals,
  });
}

function getToken(req, url) {
  let token = '';

  if (url.pathname.startsWith('/domain-dns/')) {
    const parts = url.pathname.split('/').filter(Boolean);
    token = parts[1] || '';
  }

  const queryToken = url.searchParams.get('token');
  if (queryToken) token = queryToken;

  const headerToken = req.headers['x-dns-token'];
  if (headerToken) token = String(headerToken);

  return token;
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const method = (req.method || 'GET').toUpperCase();

  if (method === 'OPTIONS') {
    res.writeHead(204, headers({ 'Access-Control-Max-Age': '86400' }));
    res.end();
    return;
  }

  if (EXPECTED_TOKEN) {
    const provided = getToken(req, url);
    if (provided !== EXPECTED_TOKEN) {
      sendJson(res, 403, { error: 'Token 无效或缺失' });
      return;
    }
  }

  const contentType = String(req.headers['content-type'] || '');

  if (method === 'POST' && contentType.includes('application/dns-message')) {
    try {
      const query = await readBody(req);
      const upstream = await doh(query);
      if (upstream.status !== 200) {
        sendJson(res, 502, { error: `上游 DoH 请求失败: ${upstream.status}` });
        return;
      }
      sendBinary(res, 200, upstream.body);
    } catch (err) {
      sendJson(res, 500, { error: err.message || String(err) });
    }
    return;
  }

  if (method === 'GET') {
    const name = url.searchParams.get('name');
    const type = (url.searchParams.get('type') || 'A').toUpperCase();
    const ecs = url.searchParams.get('edns_client_subnet')
      || url.searchParams.get('ecs')
      || url.searchParams.get('subnet')
      || '';

    if (!name) {
      sendJson(res, 400, { error: '缺少 name 参数' });
      return;
    }

    if (!TYPE_NUM[type]) {
      sendJson(res, 400, { error: '不支持的 type: ' + type });
      return;
    }

    try {
      const query = buildQuery(name, type, ecs);
      const upstream = await doh(query);
      if (upstream.status !== 200) {
        sendJson(res, 502, { error: `上游 DoH 请求失败: ${upstream.status}` });
        return;
      }
      sendJson(res, 200, toJson(dnsPacket.decode(upstream.body)));
    } catch (err) {
      sendJson(res, 500, { error: err.message || String(err) });
    }
    return;
  }

  sendJson(res, 405, { error: '只支持 GET 或 POST' });
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`DNS forwarder listening on 0.0.0.0:${PORT}`);
});
