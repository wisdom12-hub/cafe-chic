import http from 'node:http';
import { readFile, writeFile, mkdir, stat } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import crypto from 'node:crypto';

const root = path.dirname(fileURLToPath(import.meta.url));
const dataDir = process.env.DATA_DIR || path.join(root, 'data');
const dbPath = path.join(dataDir, 'db.json');
const sessions = new Map();
const mime = { '.html':'text/html; charset=utf-8', '.js':'text/javascript; charset=utf-8', '.css':'text/css; charset=utf-8', '.json':'application/json', '.jpg':'image/jpeg', '.webp':'image/webp' };
const staticFiles = new Set(['index.html', 'admin.html', 'vip.html', 'app.js', 'admin.js', 'styles.css', 'admin.css', 'vip.css']);
const assetsPath = `${path.join('public', 'assets')}${path.sep}`;
const readDb = async () => JSON.parse(await readFile(dbPath, 'utf8'));
const saveDb = db => writeFile(dbPath, JSON.stringify(db, null, 2));
const json = (res, status, data) => { res.writeHead(status, {'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'}); res.end(JSON.stringify(data)); };
const body = req => new Promise((resolve,reject)=>{let raw='';req.on('data',chunk=>raw+=chunk);req.on('end',()=>{try{resolve(raw?JSON.parse(raw):{})}catch{reject(new Error('JSON invalide'))}});req.on('error',reject)});
const hash = (password, salt=crypto.randomBytes(16).toString('hex')) => ({salt, hash:crypto.scryptSync(password,salt,64).toString('hex')});
const verify = (password, account) => crypto.timingSafeEqual(Buffer.from(hash(password,account.salt).hash,'hex'),Buffer.from(account.hash,'hex'));
const token = () => crypto.randomBytes(32).toString('hex');
const auth = async (req, res) => { const key=(req.headers.authorization||'').replace('Bearer ',''); const session=sessions.get(key); if(!session)return null; const db=await readDb(); const user=db.users.find(u=>u.id===session.userId); if(!user)return null; return user; };
const api = async (req,res,url) => {
  const db=await readDb(); const route=url.pathname;
  if(req.method==='POST'&&route==='/api/auth/register'){if(db.users.length)return json(res,409,{error:'Un compte administrateur existe déjà.'});const data=await body(req);if(process.env.ADMIN_SETUP_KEY&&data.setupKey!==process.env.ADMIN_SETUP_KEY)return json(res,403,{error:'Code de configuration invalide.'});if(!data.email||!data.password||data.password.length<8)return json(res,400,{error:'E-mail et mot de passe de 8 caractères requis.'});const p=hash(data.password);const user={id:crypto.randomUUID(),name:data.name||'Administrateur',email:data.email.toLowerCase(),...p};db.users.push(user);await saveDb(db);const t=token();sessions.set(t,{userId:user.id});return json(res,201,{token:t,user:{name:user.name,email:user.email}})}
  if(req.method==='POST'&&route==='/api/auth/login'){const data=await body(req);const user=db.users.find(u=>u.email===String(data.email||'').toLowerCase());if(!user||!verify(data.password||'',user))return json(res,401,{error:'Identifiants incorrects.'});const t=token();sessions.set(t,{userId:user.id});return json(res,200,{token:t,user:{name:user.name,email:user.email}})}
  if(req.method==='POST'&&route==='/api/orders'){const data=await body(req);const order={...data,id:`CC-${crypto.randomBytes(3).toString('hex').toUpperCase()}`,createdAt:new Date().toISOString(),status:'new'};db.orders.unshift(order);await saveDb(db);return json(res,201,order)}
  const user=await auth(req,res);if(!user)return json(res,401,{error:'Authentification requise.'});
  if(req.method==='GET'&&route==='/api/auth/me')return json(res,200,{user:{name:user.name,email:user.email}});
  if(req.method==='POST'&&route==='/api/auth/logout'){const key=(req.headers.authorization||'').replace('Bearer ','');sessions.delete(key);return json(res,200,{ok:true})}
  if(req.method==='GET'&&route==='/api/orders')return json(res,200,db.orders);
  if(req.method==='PATCH'&&route.startsWith('/api/orders/')){const item=db.orders.find(o=>o.id===route.split('/').pop());if(!item)return json(res,404,{error:'Commande introuvable.'});Object.assign(item,await body(req));await saveDb(db);return json(res,200,item)}
  if(req.method==='GET'&&route==='/api/requests')return json(res,200,db.requests);
  if(req.method==='PATCH'&&route.startsWith('/api/requests/')){const item=db.requests.find(o=>o.id===route.split('/').pop());if(!item)return json(res,404,{error:'Demande introuvable.'});Object.assign(item,await body(req));await saveDb(db);return json(res,200,item)}
  if(req.method==='GET'&&route==='/api/works')return json(res,200,db.works);
  if(req.method==='POST'&&route==='/api/works'){const item={id:`work-${crypto.randomUUID()}`,...(await body(req))};db.works.push(item);await saveDb(db);return json(res,201,item)}
  if(req.method==='PATCH'&&route.startsWith('/api/works/')){const item=db.works.find(o=>o.id===route.split('/').pop());if(!item)return json(res,404,{error:'Suivi introuvable.'});Object.assign(item,await body(req));await saveDb(db);return json(res,200,item)}
  return json(res,404,{error:'Route introuvable.'});
};
const server=http.createServer(async(req,res)=>{try{const url=new URL(req.url,`http://${req.headers.host}`);if(url.pathname.startsWith('/api/'))return await api(req,res,url);let pathname;try{pathname=decodeURIComponent(url.pathname)}catch{return json(res,404,{error:'Fichier introuvable.'})}const file=path.resolve(root,`.${pathname==='/'?'/index.html':pathname}`),relativePath=path.relative(root,file);if(!staticFiles.has(relativePath)&&!relativePath.startsWith(assetsPath))return json(res,404,{error:'Fichier introuvable.'});let fileInfo;try{fileInfo=await stat(file)}catch(error){if(error.code==='ENOENT')return json(res,404,{error:'Fichier introuvable.'});throw error}if(!fileInfo.isFile())return json(res,404,{error:'Fichier introuvable.'});res.writeHead(200,{'Content-Type':mime[path.extname(file)]||'application/octet-stream'});res.end(await readFile(file))}catch(error){json(res,500,{error:error.message})}});
await mkdir(dataDir,{recursive:true});if(!existsSync(dbPath))await saveDb({users:[],orders:[],requests:[],works:[]});server.listen(process.env.PORT||3000,()=>console.log(`Café Chic disponible sur http://localhost:${process.env.PORT||3000}`));
