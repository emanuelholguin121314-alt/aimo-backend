import express from 'express';
import {randomBytes,scrypt,timingSafeEqual,createHmac,generateKeyPairSync,createPrivateKey,createPublicKey,sign} from 'node:crypto';
import {promisify} from 'node:util';
import {pool} from './db.js';
import {migrate} from './schema.js';

const scr=promisify(scrypt);
const b64=x=>Buffer.from(x).toString('base64url');
const eq=(a,b)=>a.length===b.length&&timingSafeEqual(Buffer.from(a),Buffer.from(b));
const h=f=>(q,r,n)=>f(q,r,n).catch(e=>{console.error(e);r.status(500).json({error:'Error del servidor'})});

async function setting(k,make){
  const g=async()=>(await pool.query('SELECT value FROM settings WHERE key=$1',[k])).rows[0]?.value;
  return (await g())||(await pool.query('INSERT INTO settings(key,value) VALUES($1,$2) ON CONFLICT DO NOTHING',[k,make()]),await g());
}
let SESSION,PRIV,JWK;
async function init(){
  await migrate();
  SESSION=await setting('session_secret',()=>randomBytes(32).toString('hex'));
  const pem=await setting('entitlement_key',()=>generateKeyPairSync('ec',{namedCurve:'P-256'}).privateKey.export({type:'pkcs8',format:'pem'}));
  PRIV=createPrivateKey(pem);JWK=createPublicKey(PRIV).export({format:'jwk'});
}

// Sesión: uid.vence.firma (30 días)
const mac=p=>createHmac('sha256',SESSION).update(p).digest('base64url');
const session=uid=>{const p=`${uid}.${Date.now()+30*864e5}`;return p+'.'+mac(p)};
function readSession(t){
  const [uid,exp,sig]=String(t||'').split('.');if(!sig)return null;
  return eq(sig,mac(`${uid}.${exp}`))&&+exp>Date.now()?uid:null;
}
// Certificado de acceso firmado (ES256). La app lo verifica con la llave pública.
function cert(body){
  const d=b64(JSON.stringify({alg:'ES256',typ:'JWT'}))+'.'+b64(JSON.stringify(body));
  return d+'.'+sign('sha256',Buffer.from(d),{key:PRIV,dsaEncoding:'ieee-p1363'}).toString('base64url');
}
async function entitlement(uid){
  const s=(await pool.query(`SELECT s.plan_code,s.current_period_end FROM subscriptions s JOIN plans p ON p.code=s.plan_code
    WHERE s.user_id=$1 AND s.status='active' AND s.current_period_end>now() ORDER BY p.rank DESC LIMIT 1`,[uid])).rows[0];
  const tier=s?.plan_code||'none',end=s?.current_period_end||null;
  const features=(await pool.query('SELECT feature FROM plan_features WHERE plan_code=$1 ORDER BY feature',[tier])).rows.map(r=>r.feature);
  const quotas=Object.fromEntries((await pool.query('SELECT quota,monthly_limit FROM plan_quotas WHERE plan_code=$1',[tier])).rows.map(r=>[r.quota,r.monthly_limit]));
  const now=Date.now(),body={sub:uid,tier,features,quotas,period_end:end,iat:now,exp:Math.min(now+72*36e5,end?+new Date(end):Infinity)};
  return {...body,certificate:cert(body)};
}
const can=async(uid,f)=>(await entitlement(uid)).features.includes(f);

const tries=new Map();
const limited=k=>{const n=(tries.get(k)||[]).filter(t=>Date.now()-t<9e5);tries.set(k,n);return n.length>=10};
const fail=k=>tries.set(k,[...(tries.get(k)||[]),Date.now()]);

const app=express();app.set('trust proxy',1);app.use(express.json({limit:'10kb'}));
app.use((q,r,n)=>{r.set({'Access-Control-Allow-Origin':'*','Access-Control-Allow-Headers':'Content-Type,Authorization,X-Admin-Key','Access-Control-Allow-Methods':'GET,POST,OPTIONS'});q.method==='OPTIONS'?r.sendStatus(204):n()});
const needAuth=h(async(q,r,n)=>{const uid=readSession((q.headers.authorization||'').replace(/^Bearer /,''));if(!uid)return r.status(401).json({error:'Sesión inválida'});q.uid=uid;n()});

app.get('/health',(_,r)=>r.json({ok:true}));
app.get('/public-key',(_,r)=>r.json(JWK));
app.get('/plans',h(async(_,r)=>{
  const pl=(await pool.query("SELECT code,name,rank FROM plans WHERE active AND code<>'none' ORDER BY rank")).rows;
  const pr=(await pool.query('SELECT plan_code,period,amount_cop FROM plan_prices')).rows;
  const f=(await pool.query('SELECT plan_code,feature FROM plan_features ORDER BY feature')).rows;
  const qu=(await pool.query('SELECT plan_code,quota,monthly_limit FROM plan_quotas')).rows;
  r.json({currency:'COP',plans:pl.map(p=>({...p,
    prices:Object.fromEntries(pr.filter(x=>x.plan_code===p.code).map(x=>[x.period,+x.amount_cop])),
    features:f.filter(x=>x.plan_code===p.code).map(x=>x.feature),
    quotas:Object.fromEntries(qu.filter(x=>x.plan_code===p.code).map(x=>[x.quota,x.monthly_limit]))}))});
}));

app.post('/auth/register',h(async(q,r)=>{
  const e=String(q.body?.email||'').trim().toLowerCase(),pw=String(q.body?.password||'');
  if(!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e)||e.length>254)return r.status(400).json({error:'Correo inválido'});
  if(pw.length<8||pw.length>200)return r.status(400).json({error:'La contraseña debe tener al menos 8 caracteres'});
  const s=randomBytes(16),k=await scr(pw,s,64);
  const i=await pool.query('INSERT INTO users(email,pass_hash) VALUES($1,$2) ON CONFLICT DO NOTHING RETURNING id',[e,s.toString('hex')+':'+k.toString('hex')]);
  if(!i.rows[0])return r.status(409).json({error:'Ese correo ya está registrado'});
  r.json({token:session(i.rows[0].id)});
}));
app.post('/auth/login',h(async(q,r)=>{
  const e=String(q.body?.email||'').trim().toLowerCase(),pw=String(q.body?.password||''),key=q.ip+'|'+e;
  if(limited(key))return r.status(429).json({error:'Demasiados intentos. Espera 15 minutos.'});
  const u=(await pool.query('SELECT id,pass_hash FROM users WHERE email=$1',[e])).rows[0];
  let ok=false;
  if(u){const [s,k]=u.pass_hash.split(':');ok=timingSafeEqual(await scr(pw,Buffer.from(s,'hex'),64),Buffer.from(k,'hex'))}
  if(!ok){fail(key);return r.status(401).json({error:'Correo o contraseña incorrectos'})}
  r.json({token:session(u.id)});
}));
app.get('/me/entitlement',needAuth,h(async(q,r)=>r.json(await entitlement(q.uid))));
app.get('/me/can/:feature',needAuth,h(async(q,r)=>r.json({feature:q.params.feature,allowed:await can(q.uid,q.params.feature)})));

// SOLO PRUEBAS: asignación manual de plan. Se reemplaza por pagos verificados (webhooks) en la Etapa 4.
app.get('/admin',(_,r)=>r.type('html').send(`<!DOCTYPE html><meta name=viewport content="width=device-width,initial-scale=1"><body style="font:16px system-ui;background:#07040f;color:#f3ecff;padding:16px"><h3>Asignar plan (pruebas)</h3>
<input id=e placeholder=correo style=width:100%;padding:10px;margin:4px><select id=p style=width:100%;padding:10px;margin:4px><option>essential<option>pro<option>studio<option>none</select><input id=d value=30 type=number style=width:100%;padding:10px;margin:4px><input id=k type=password placeholder="ADMIN_KEY" style=width:100%;padding:10px;margin:4px>
<button onclick="go()" style=padding:12px;margin:4px>Aplicar</button><pre id=o></pre>
<script>async function go(){const r=await fetch('/admin/grant',{method:'POST',headers:{'Content-Type':'application/json','X-Admin-Key':k.value},body:JSON.stringify({email:e.value,plan:p.value,days:+d.value})});o.textContent=await r.text()}</script>`));
app.post('/admin/grant',h(async(q,r)=>{
  const k=process.env.ADMIN_KEY;if(!k)return r.status(503).json({error:'ADMIN_KEY no configurada'});
  if(!eq(String(q.headers['x-admin-key']||''),k))return r.status(401).json({error:'Clave incorrecta'});
  const {email,plan,days}=q.body||{};
  const u=(await pool.query('SELECT id FROM users WHERE email=$1',[String(email||'').trim().toLowerCase()])).rows[0];
  if(!u)return r.status(404).json({error:'Usuario no encontrado'});
  if(!(await pool.query('SELECT 1 FROM plans WHERE code=$1 AND active',[plan])).rows[0])return r.status(400).json({error:'Plan inválido'});
  const d=Math.min(Math.max(parseInt(days)||30,1),3660);
  await pool.query("UPDATE subscriptions SET status='replaced' WHERE user_id=$1 AND status='active'",[u.id]);
  if(plan!=='none')await pool.query("INSERT INTO subscriptions(user_id,plan_code,status,current_period_end,source) VALUES($1,$2,'active',now()+make_interval(days=>$3),'manual')",[u.id,plan,d]);
  r.json({ok:true,plan,days:d});
}));

// ================= IA de género: aprende de tus ejemplos =================
const AI='ai_genre';
const GENRE_LIST=['House','Afro House','Tech House','Deep House','Melodic House','Techno','Guaracha','Aleteo','Zapateo','Champeta','Amapiano','Electro','EDM','Reggaetón','Otros'];
// Respaldo cuando aún hay pocos ejemplos: género -> [BPM típico, tolerancia]
const RULES={'Amapiano':[112,5],'Deep House':[121,4],'Afro House':[122,4],'House':[124,5],'Tech House':[126,3],'Electro':[128,5],'EDM':[128,4],'Techno':[133,6]};
const num=(v,lo,hi)=>Number.isFinite(v)&&v>=lo&&v<=hi;
const goodFeatures=f=>f&&num(f.bpm,40,220)&&num(f.bpmConf,0,1)&&num(f.centroid,0,12000)&&Array.isArray(f.bands)&&f.bands.length===8;
// Huella de una canción: tempo, brillo, energía y reparto de graves/medios/agudos
const vec=f=>[f.bpm,f.centroid,f.rolloff,f.zcr,f.rmsDb,f.dyn,...f.bands].map(x=>Number(x)||0);
const W=[1.5,1,1,.8,.7,.7,...Array(8).fill(1)]; // el tempo pesa un poco más, pero no decide solo

function byRules(f){
  const sc=Object.entries(RULES).map(([g,[c,w]])=>[g,Math.exp(-.5*((f.bpm-c)/w)**2)]);
  const tot=sc.reduce((a,[,s])=>a+s,0)||1,k=Math.min(1,.4+f.bpmConf);
  const top=sc.map(([genre,s])=>({genre,confidence:+((s/tot)*k).toFixed(2)})).sort((a,b)=>b.confidence-a.confidence);
  return {genre:top[0].genre,confidence:top[0].confidence,alternatives:top.slice(1,3)};
}
let LAB={t:0,rows:[],mu:[],sd:[]};
async function labels(){
  if(Date.now()-LAB.t<6e4)return LAB;
  const rows=(await pool.query("SELECT genre,features FROM ai_labels WHERE genre<>'Otros' ORDER BY id DESC LIMIT 5000")).rows
    .map(r=>({genre:r.genre,v:vec(r.features)}));
  const n=rows.length||1,d=W.length,mu=Array(d).fill(0),va=Array(d).fill(0);
  rows.forEach(r=>r.v.forEach((x,i)=>mu[i]+=x/n));
  rows.forEach(r=>r.v.forEach((x,i)=>va[i]+=(x-mu[i])**2/n));
  LAB={t:Date.now(),rows,mu,sd:va.map(s=>Math.sqrt(s)||1)};return LAB;
}
function knn(f,L,k=5){ // compara con las canciones más parecidas que ya tienen género
  const v=vec(f),z=(x,i)=>(x-L.mu[i])/L.sd[i];
  const near=L.rows.map(r=>{let s=0;for(let i=0;i<v.length;i++)s+=W[i]*(z(v[i],i)-z(r.v[i],i))**2;return {g:r.genre,d:Math.sqrt(s)}})
    .sort((a,b)=>a.d-b.d).slice(0,k);
  const votes={};near.forEach(x=>votes[x.g]=(votes[x.g]||0)+1/(x.d+.1));
  const tot=Object.values(votes).reduce((a,b)=>a+b,0)||1;
  const top=Object.entries(votes).map(([genre,s])=>({genre,confidence:+(s/tot).toFixed(2)})).sort((a,b)=>b.confidence-a.confidence);
  return {genre:top[0].genre,confidence:top[0].confidence,alternatives:top.slice(1,3)};
}
async function needPaid(q,r){
  const ent=await entitlement(q.uid);
  if(ent.features.includes(AI))return ent;
  r.status(403).json({error:'La detección con IA está disponible en los planes de pago.'});return null;
}
app.post('/ai/genre',needAuth,h(async(q,r)=>{
  const ent=await needPaid(q,r);if(!ent)return;
  const f=q.body?.features;
  if(!goodFeatures(f))return r.status(400).json({error:'No se pudo medir el tempo de esta canción.'});
  const limit=ent.quotas[AI]??null,month=new Date().toISOString().slice(0,7);
  const u=await pool.query(`INSERT INTO usage(user_id,quota,month,used) VALUES($1,$2,$3,1)
    ON CONFLICT(user_id,quota,month) DO UPDATE SET used=usage.used+1
    WHERE $4::int IS NULL OR usage.used<$4 RETURNING used`,[String(q.uid),AI,month,limit]);
  if(!u.rows[0])return r.status(429).json({error:'Llegaste al límite mensual de análisis de tu plan.'});
  const L=await labels(),gs=new Set(L.rows.map(x=>x.genre));
  const learned=L.rows.length>=8&&gs.size>=2; // con pocos ejemplos usa las reglas por BPM
  r.json({...(learned?knn(f,L):byRules(f)),source:learned?'ejemplos':'reglas',examples:L.rows.length,used:u.rows[0].used,limit});
}));
// El usuario confirma o corrige un género: la canción pasa a ser un ejemplo de entrenamiento
app.post('/ai/feedback',needAuth,h(async(q,r)=>{
  if(!(await needPaid(q,r)))return;
  const genre=String(q.body?.genre||'').trim(),f=q.body?.features;
  if(!GENRE_LIST.includes(genre)||!goodFeatures(f))return r.status(400).json({error:'Datos inválidos.'});
  if(f.at)await pool.query("DELETE FROM ai_labels WHERE user_id=$1 AND features->>'at'=$2",[String(q.uid),String(f.at)]);
  await pool.query('INSERT INTO ai_labels(user_id,genre,features) VALUES($1,$2,$3)',[String(q.uid),genre,JSON.stringify(f)]);
  LAB.t=0;r.json({ok:true});
}));

app.listen(process.env.PORT||3000,()=>console.log('Servidor escuchando'));
init().then(()=>console.log('API lista')).catch(e=>console.error('Error al iniciar:',e.message));
