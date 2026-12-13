// 發布前的自動檢查：資料檔格式正確，而且 XT16_PW 這組密碼能解開所有加密內容。
// 密碼只從環境變數 XT16_PW 讀取，不會印出來。
import { readFileSync, existsSync, readdirSync } from 'node:fs';
import { createHash, pbkdf2Sync, createDecipheriv } from 'node:crypto';
import { join } from 'node:path';

const root = process.argv[2] || '.';
const errors = [];
const fail = msg => errors.push(msg);

// 1. 每個 data/*.json 都要能讀
const data = {};
for (const f of readdirSync(join(root, 'data')).filter(f => f.endsWith('.json'))) {
  try { data[f.replace(/\.json$/, '')] = JSON.parse(readFileSync(join(root, 'data', f), 'utf8')); }
  catch (e) { fail(`data/${f} 不是正確的 JSON：${e.message}`); }
}
if (!existsSync(join(root, 'index.html'))) fail('找不到 index.html');

const pw = (process.env.XT16_PW || '').trim();
const lock = data.baseball?.lock;
const players = data.baseball?.players || [];

if (!lock) {
  console.log('baseball.json 沒有 lock，略過密碼檢查。');
} else if (!pw) {
  fail('沒有讀到 XT16_PW：請到 Settings > Secrets and variables > Actions 加上這個 secret。');
} else {
  // 2. 密碼要符合 lock.default 的雜湊
  const hash = createHash('sha256').update(`${lock.salt}:${pw}`).digest('hex');
  if (hash !== lock.default) {
    fail('XT16_PW 跟網站上的球員密碼不一樣（雜湊對不起來），請確認 secret 填的是全班共用的那組密碼。');
  } else {
    const key = pbkdf2Sync(pw, Buffer.from(lock.photoSalt, 'hex'), lock.iter || 120000, 32, 'sha256');
    const own = seat => { const h = (lock.players || {})[String(+seat)]; return !h || h === lock.default; };
    const dec = c => {
      const iv = Buffer.from(c.iv, 'base64'), buf = Buffer.from(c.ct, 'base64');
      const d = createDecipheriv('aes-256-gcm', key, iv);
      d.setAuthTag(buf.subarray(buf.length - 16));
      return Buffer.concat([d.update(buf.subarray(0, buf.length - 16)), d.final()]);
    };
    let n = 0;
    for (const p of players) {
      if (!own(p.seat)) continue;  // 個別另設密碼的座號，用共用密碼解不開，略過
      if (p.secret) {
        try { JSON.parse(dec(p.secret).toString('utf8')); n++; }
        catch { fail(`${p.seat} 號的全名／生日解不開`); }
      }
      if (p.photo) {
        const file = join(root, p.photo);
        if (!existsSync(file)) { fail(`${p.seat} 號的照片檔不見了：${p.photo}`); continue; }
        try {
          const img = dec(JSON.parse(readFileSync(file, 'utf8')));
          if (img[0] !== 0xff || img[1] !== 0xd8) fail(`${p.seat} 號的照片解開後不是 JPEG`);
          else n++;
        } catch { fail(`${p.seat} 號的照片解不開：${p.photo}`); }
      }
    }
    for (const [seat, c] of Object.entries(data.capsule?.letters || {})) {
      if (!own(seat)) continue;
      try { JSON.parse(dec(c).toString('utf8')); n++; } catch { fail(`${seat} 號給三年後的信解不開`); }
    }
    for (const [seat, cards] of Object.entries(data.cheers?.cards || {})) {
      if (!own(seat)) continue;
      cards.forEach((c, i) => {
        try { JSON.parse(dec(c).toString('utf8')); n++; } catch { fail(`${seat} 號的第 ${i + 1} 張加油卡解不開`); }
      });
    }
    console.log(`密碼正確，${n} 項加密內容都解得開。`);
  }
}

if (errors.length) {
  for (const e of errors) console.log(`::error::${e}`);
  process.exit(1);
}
console.log('檢查通過。');
