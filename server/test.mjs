import w from './worker.js';import fs from 'fs';import crypto from 'crypto';
const store=new Map();const LIC={async get(k){return store.has(k)?store.get(k):null},async put(k,v){store.set(k,v)},async delete(k){store.delete(k)},async list({prefix}){return{keys:[...store.keys()].filter(k=>k.startsWith(prefix)).map(name=>({name}))}}};
const salt=crypto.randomBytes(16);const it=10000;const h=crypto.pbkdf2Sync('pw-test',salt,it,32,'sha256');
const env={LIC,ADMIN_HASH:`${it}$${salt.toString('base64')}$${h.toString('base64')}`};
const call=async(p,b,tok)=>{const r=await w.fetch(new Request('https://x'+p,{method:'POST',headers:{authorization:tok?'Bearer '+tok:''},body:JSON.stringify(b||{})}),env);return r.json()};
const ok=(n,c)=>console.log((c?'PASS ':'FAIL ')+n);
let r=await call('/admin/api/login',{password:'bad'});ok('bad pw rejected',!r.ok);
r=await call('/admin/api/login',{password:'pw-test'});ok('login',r.ok);const T=r.token;
ok('unauth blocked',(await call('/admin/api/list',{})).err==='unauth');
r=await call('/admin/api/mint',{hours:2,redeemDays:30,maxInst:1,n:2,note:'a'},T);ok('mint',r.ok&&r.codes.length===2);const [c1,c2]=r.codes;
r=await call('/api/activate',{code:c1.toLowerCase(),inst:'I1'});ok('activate',r.ok&&r.exp>Date.now()&&!r.life);const id=r.id;
ok('2nd device blocked',!(await call('/api/activate',{code:c1,inst:'I2'})).ok);
ok('same device ok',(await call('/api/activate',{code:c1,inst:'I1'})).ok);
ok('check ok',(await call('/api/check',{id,inst:'I1'})).ok);
await call('/admin/api/update',{id,action:'suspend'},T);ok('suspended',(await call('/api/check',{id,inst:'I1'})).status==='suspended');
await call('/admin/api/update',{id,action:'resume'},T);ok('resumed',(await call('/api/check',{id,inst:'I1'})).ok);
const e0=(await call('/api/check',{id,inst:'I1'})).exp;await call('/admin/api/update',{id,action:'renew',hours:24},T);ok('renew +24h',(await call('/api/check',{id,inst:'I1'})).exp-e0===86400000);
await call('/admin/api/update',{id,action:'renew',hours:'life'},T);r=await call('/api/check',{id,inst:'I1'});ok('lifetime',r.life&&r.ok);
await call('/admin/api/update',{id,action:'revoke'},T);ok('revoked',!(await call('/api/check',{id,inst:'I1'})).ok);
// signed code through server
const seed=fs.readFileSync('/tmp/lic_seed.keep','utf8').trim();const hh=crypto.createHash('sha256').update(seed).digest();const priv=crypto.createPrivateKey({key:Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),hh]),format:'der',type:'pkcs8'});
function mk(hrs){const msg=Buffer.concat([Buffer.from([1]),crypto.randomBytes(4),Buffer.from([(hrs>>>24)&255,(hrs>>>16)&255,(hrs>>>8)&255,hrs&255,0,0])]);const all=Buffer.concat([msg,crypto.sign(null,Buffer.concat([Buffer.from('KAF1'),msg]),priv)]);const A='0123456789ABCDEFGHJKMNPQRSTVWXYZ';let bits=0,v=0,o='';for(const b of all){v=(v<<8)|b;bits+=8;while(bits>=5){bits-=5;o+=A[(v>>bits)&31];v&=(1<<bits)-1}}if(bits)o+=A[(v<<(5-bits))&31];return 'KAF1-'+o.match(/.{1,6}/g).join('-')}
const sc=mk(48);r=await call('/api/activate',{code:sc,inst:'S1'});ok('signed code activates via server',r.ok&&r.exp-Date.now()>47*3600000);
ok('signed 2nd device blocked',!(await call('/api/activate',{code:sc,inst:'S2'})).ok);
ok('tampered signed rejected',!(await call('/api/activate',{code:sc.slice(0,-2)+'00',inst:'S3'})).ok);
r=await call('/api/activate',{code:mk(0xffffffff),inst:'L1'});ok('signed lifetime',r.ok&&r.life);
await call('/admin/api/update',{id:r.id,action:'revoke'},T);ok('revoke signed lifetime',!(await call('/api/activate',{code:'x',inst:'L1'})).ok);
r=await call('/admin/api/list',{},T);ok('list',r.items.length===5);
for(let i=0;i<9;i++)await call('/admin/api/login',{password:'bad'});ok('lockout after failures',(await call('/admin/api/login',{password:'pw-test'})).err.includes('محاولات'));
