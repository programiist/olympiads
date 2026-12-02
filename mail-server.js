// Почтовый сервер для кодов подтверждения Achieve Olympiads (Node.js 18+).
// Установка:  npm i express nodemailer cors express-rate-limit
// Запуск:     GMAIL_USER=you@gmail.com GMAIL_APP_PASSWORD=xxxxxxxxxxxxxxxx ALLOWED_ORIGIN=https://ваш-сайт node mail-server.js
// Не проверялся в этой среде: проверьте на своём компьютере перед публикацией.
const express = require("express");
const cors = require("cors");
const crypto = require("crypto");
const nodemailer = require("nodemailer");
const rateLimit = require("express-rate-limit");

const { GMAIL_USER, GMAIL_APP_PASSWORD, ALLOWED_ORIGIN, PORT = 3000 } = process.env;
if (!GMAIL_USER || !GMAIL_APP_PASSWORD) throw new Error("Задайте GMAIL_USER и GMAIL_APP_PASSWORD");

const mailer = nodemailer.createTransport({ service: "gmail", auth: { user: GMAIL_USER, pass: GMAIL_APP_PASSWORD } });
const app = express();
app.use(express.json({ limit: "2kb" }));
app.use(cors({ origin: ALLOWED_ORIGIN || false, methods: ["POST"] }));
app.set("trust proxy", 1);
app.use(rateLimit({ windowMs: 10 * 60 * 1000, max: 30 }));

const codes = new Map(); // email -> { hash, exp, tries, last }
const sha = (x) => crypto.createHash("sha256").update(x).digest("hex");
const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,255}\.[^\s@]{2,}$/;

app.post("/api/send-code", async (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  if (!EMAIL.test(email)) return res.status(400).json({ ok: false });
  const prev = codes.get(email);
  if (prev && Date.now() - prev.last < 60_000) return res.status(429).json({ ok: false }); // не чаще раза в минуту
  const code = String(crypto.randomInt(100000, 1000000));
  codes.set(email, { hash: sha(email + code), exp: Date.now() + 10 * 60_000, tries: 0, last: Date.now() });
  try {
    await mailer.sendMail({
      from: `Achieve Olympiads <${GMAIL_USER}>`, to: email,
      subject: "Код подтверждения Achieve Olympiads",
      text: `Ваш код: ${code}\nОн действует 10 минут. Если вы не регистрировались, просто проигнорируйте письмо.`,
    });
    res.json({ ok: true });
  } catch (e) { codes.delete(email); res.status(502).json({ ok: false }); }
});

app.post("/api/verify-code", (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const code = String(req.body.code || "");
  const rec = codes.get(email);
  if (!rec || Date.now() > rec.exp || rec.tries >= 5) return res.json({ ok: false });
  rec.tries++;
  const ok = crypto.timingSafeEqual(Buffer.from(sha(email + code)), Buffer.from(rec.hash));
  if (ok) codes.delete(email);
  res.json({ ok });
});

app.listen(PORT, () => console.log("Mail server on :" + PORT));
