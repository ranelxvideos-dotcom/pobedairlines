const express = require('express');
const { Pool } = require('pg');
const crypto = require('crypto');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 10000;
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.DATABASE_URL ? { rejectUnauthorized: false } : false });
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const SESSION_SECRET = process.env.SESSION_SECRET;

app.set('trust proxy', 1);
app.use(express.json({limit:'12mb'}));
app.use(express.static(path.join(__dirname)));

function sign(value) { return crypto.createHmac('sha256', SESSION_SECRET).update(value).digest('hex'); }
function isAdmin(req) {
  const raw = req.headers.cookie || '';
  const m = raw.match(/(?:^|; )pobeda_admin=([^;]+)/);
  if (!m) return false;
  const [expires, sig] = decodeURIComponent(m[1]).split('.');
  if (!expires || !sig || Number(expires) < Date.now()) return false;
  const expected = sign(expires);
  return crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected));
}
function requireAdmin(req,res,next) { if (!isAdmin(req)) return res.status(401).json({error:'Требуется вход администратора'}); next(); }

const initialState = {
  airports: [
    {id:'ap1',name:'Паланга',code:'PLQ',desc:'Аэропорт Паланга (код PLQ). Прямые рейсы авиакомпании «Победа».'},
    {id:'ap2',name:'Ило',code:'ILO',desc:'Аэропорт Ило (код ILO). Регулярные и чартерные рейсы в игре.'}
  ],
  flights: [],
  fleet: [{id:'fl1',model:'Boeing 737-800',reg:'Next Generation • Фирменная ливрея «Победа»',desc:'Основной среднемагистральный лайнер авиакомпании. Оснащён винглетами и комфортабельным салоном экономического класса.',image:''}],
  news: [],
  vacancies: [
    {role:'Пилот',desc:'Управление воздушным судном и выполнение рейсов.',open:true},
    {role:'Бортпроводник',desc:'Забота о пассажирах и работа в салоне.',open:true},
    {role:'Диспетчер',desc:'Подготовка расписания и координация рейсов.',open:true},
    {role:'Медиа',desc:'Фото, видео, публикации и оформление.',open:true},
    {role:'Наземная служба',desc:'Регистрация, посадка и обслуживание рейсов.',open:true}
  ],
  applications: [], registrations: [], notifications: []
};

async function init() {
  await pool.query(`CREATE TABLE IF NOT EXISTS pobeda_shared_state (id INTEGER PRIMARY KEY CHECK (id=1), data JSONB NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
  await pool.query(`INSERT INTO pobeda_shared_state(id,data) VALUES(1,$1::jsonb) ON CONFLICT(id) DO NOTHING`, [JSON.stringify(initialState)]);
}
async function getState() { const r=await pool.query('SELECT data FROM pobeda_shared_state WHERE id=1'); return r.rows[0]?.data || initialState; }
async function putState(data) { await pool.query('UPDATE pobeda_shared_state SET data=$1::jsonb, updated_at=NOW() WHERE id=1',[JSON.stringify(data)]); }

app.get('/api/health', (req,res)=>res.json({ok:true}));
app.get('/api/state', async (req,res)=>{ try { res.set('Cache-Control','no-store'); res.json(await getState()); } catch(e) { console.error(e); res.status(500).json({error:'Ошибка базы данных'}); } });
app.post('/api/admin/login', (req,res)=>{
  if (!ADMIN_PASSWORD || !SESSION_SECRET) return res.status(503).json({error:'Администратор не настроен на Render'});
  const a=Buffer.from(String(req.body?.password || '')); const b=Buffer.from(ADMIN_PASSWORD);
  if (a.length!==b.length || !crypto.timingSafeEqual(a,b)) return res.status(401).json({error:'Неверный пароль'});
  const expires=String(Date.now()+12*60*60*1000); const token=expires+'.'+sign(expires);
  res.setHeader('Set-Cookie',`pobeda_admin=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=43200`);
  res.json({ok:true});
});
app.post('/api/admin/logout',(req,res)=>{res.setHeader('Set-Cookie','pobeda_admin=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0');res.json({ok:true});});
app.put('/api/state',requireAdmin,async(req,res)=>{ try { const d=req.body; if(!d || typeof d!=='object' || Array.isArray(d)) return res.status(400).json({error:'Некорректные данные'}); await putState(d); res.json({ok:true}); } catch(e){console.error(e);res.status(500).json({error:'Не удалось сохранить'});} });
app.post('/api/applications',async(req,res)=>{ try { const a=req.body; if(!a || !a.id || !a.profileId || !a.roblox || !a.role) return res.status(400).json({error:'Заполните обязательные поля'}); const d=await getState(); d.applications=d.applications||[]; if(d.applications.some(x=>x.id===a.id)) return res.status(409).json({error:'Заявка уже существует'}); d.applications.unshift({...a,status:'Новая'}); await putState(d); res.status(201).json({ok:true}); } catch(e){console.error(e);res.status(500).json({error:'Не удалось отправить заявку'});} });
app.post('/api/registrations',async(req,res)=>{ try { const r=req.body; if(!r || !r.id || !r.flightId || !r.profileId) return res.status(400).json({error:'Некорректная запись'}); const d=await getState(); d.registrations=d.registrations||[]; if(d.registrations.some(x=>x.flightId===r.flightId && x.profileId===r.profileId)) return res.status(409).json({error:'Вы уже записаны на этот рейс'}); d.registrations.push(r); await putState(d); res.status(201).json({ok:true}); } catch(e){console.error(e);res.status(500).json({error:'Не удалось записаться'});} });
app.get('*',(req,res)=>res.sendFile(path.join(__dirname,'index.html')));
init().then(()=>app.listen(PORT,'0.0.0.0',()=>console.log(`Pobeda server listening on ${PORT}`))).catch(e=>{console.error('Database init failed',e);process.exit(1);});
