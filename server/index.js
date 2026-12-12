require('dotenv').config();
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const multer = require('multer');
const crypto = require('crypto');
const path = require('path');
const jwt = require('jsonwebtoken');
const { createClient } = require('@supabase/supabase-js');
const defaultData = require('./default-data');

const app = express();
const supabaseUrl = process.env.SUPABASE_URL;
const serviceKey = process.env.SUPABASE_SERVICE_ROLE_KEY;
if (!supabaseUrl || !serviceKey) throw new Error('Missing SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY');
if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) throw new Error('SESSION_SECRET must be at least 32 characters');
if (!process.env.ADMIN_USERNAME || !process.env.ADMIN_PASSWORD || process.env.ADMIN_PASSWORD.length < 14) throw new Error('Set ADMIN_USERNAME and ADMIN_PASSWORD (14+ characters)');
const adminPasswordHash = bcrypt.hashSync(process.env.ADMIN_PASSWORD, 12);
const supabase = createClient(supabaseUrl, serviceKey, { auth: { persistSession: false, autoRefreshToken: false } });
const BUCKET = 'uploads';

app.set('trust proxy', 1);
app.use(express.static(path.join(__dirname, '..', 'public'), { dotfiles: 'deny' }));
app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' }, contentSecurityPolicy: { directives: {
  defaultSrc: ["'self'"], scriptSrc: ["'self'"], styleSrc: ["'self'", "'unsafe-inline'"],
  frameSrc: ["'self'", 'https://www.youtube.com', 'https://www.youtube-nocookie.com', 'https://player.vimeo.com'],
  mediaSrc: ["'self'", 'https:', 'blob:'], imgSrc: ["'self'", 'data:', 'https:'],
  connectSrc: ["'self'", 'https://router.project-osrm.org'], objectSrc: ["'none'"]
}}}));
app.use(express.json({ limit: '1mb' }));
app.use((req, res, next) => {
  if (['POST','PUT','PATCH','DELETE'].includes(req.method) && req.path.startsWith('/api/')) {
    const origin = req.get('origin');
    if (origin) { try { if (new URL(origin).host !== req.get('host')) return res.status(403).json({error:'Cross-origin request blocked'}); }
      catch { return res.status(403).json({error:'Invalid origin'}); } }
  }
  next();
});
const loginLimiter = rateLimit({ windowMs: 15*60*1000, max: 8, standardHeaders: true, legacyHeaders: false });
const publicActionLimiter = rateLimit({ windowMs: 10*60*1000, max: 25, standardHeaders: true, legacyHeaders: false });
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 35*1024*1024, files: 12 },
  fileFilter: (req,file,cb) => cb((/^image\/(jpeg|png|webp)$/.test(file.mimetype) || /^video\/(mp4|webm)$/.test(file.mimetype)) ? null : new Error('صيغة الملف غير مدعومة')) });

function setAdminCookie(res, token) {
  res.cookie('br_session', token, { httpOnly:true, sameSite:'strict', secure:process.env.NODE_ENV === 'production', maxAge:4*60*60*1000, path:'/' });
}
function admin(req,res,next) {
  const token = req.cookies?.br_session || (req.headers.cookie || '').split(';').map(x=>x.trim()).find(x=>x.startsWith('br_session='))?.slice(11);
  if (!token) return res.status(401).json({error:'Authentication required'});
  try { req.adminSession = jwt.verify(decodeURIComponent(token), process.env.SESSION_SECRET); if(req.adminSession.role !== 'admin') throw new Error('role'); next(); }
  catch { return res.status(401).json({error:'Authentication required'}); }
}
// Cookie parsing kept dependency-free.
app.use((req,res,next)=>{ req.cookies = {}; for (const part of (req.headers.cookie||'').split(';')) { const i=part.indexOf('='); if(i>0) req.cookies[part.slice(0,i).trim()] = decodeURIComponent(part.slice(i+1).trim()); } next(); });

async function getData(column='published') {
  const { data, error } = await supabase.from('settings').select('draft,published').eq('id',1).maybeSingle();
  if (error) throw error;
  if (!data) return defaultData;
  return data[column] || defaultData;
}
async function saveData(column, value) {
  const current = await supabase.from('settings').select('draft,published').eq('id',1).maybeSingle();
  if (current.error) throw current.error;
  const row = current.data || { id:1, draft:defaultData, published:defaultData };
  row[column] = value;
  const { error } = await supabase.from('settings').upsert(row, { onConflict:'id' });
  if (error) throw error;
}
function turinToday(){ return new Intl.DateTimeFormat('en-CA',{timeZone:'Europe/Rome',year:'numeric',month:'2-digit',day:'2-digit'}).format(new Date()); }
function validISODate(date){ if(typeof date!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(date)) return false; const d=new Date(date+'T00:00:00Z'); return Number.isFinite(d.getTime())&&d.toISOString().slice(0,10)===date; }
function withinWindow(date){ if(!validISODate(date)) return false; const a=new Date(turinToday()+'T12:00:00Z'), b=new Date(date+'T12:00:00Z'); const days=Math.floor((b-a)/86400000); return days>=0&&days<7; }
function safeItems(items, data, withOption=true) {
  return items.slice(0,40).map(x=>{
    const p=data.products.find(p=>p.id===x.id&&p.active);
    if(!p) throw new Error('منتج غير متاح');
    const qty=Math.max(1,Math.min(30,Number(x.qty)||1));
    const op=withOption?p.options?.[Number(x.optionIndex)]:null;
    return {id:p.id,name:(p.name?.it||p.id)+(op?' · '+(op.label?.it||''):''),qty,price:Math.max(0,Number(p.price)||0)+Math.max(0,Number(op?.price)||0)};
  });
}
function totalFor(items, data, delivery=false) {
  return items.reduce((s,x)=>s+x.price*x.qty,0)*(1+Math.max(0,Math.min(30,Number(data.settings.taxPercent)||0))/100)+(delivery?Math.max(0,Number(data.settings.deliveryFee)||0):0);
}

app.post('/api/admin/login', loginLimiter, async(req,res)=>{
  const {username,password}=req.body||{};
  if(username!==process.env.ADMIN_USERNAME || !await bcrypt.compare(String(password||''), adminPasswordHash))
    return res.status(401).json({error:'بيانات الدخول غير صحيحة'});
  const token=jwt.sign({role:'admin',sub:'restaurant-admin'},process.env.SESSION_SECRET,{expiresIn:'4h'});
  setAdminCookie(res,token); res.json({ok:true});
});
app.post('/api/admin/logout',admin,(req,res)=>{res.clearCookie('br_session',{path:'/'});res.json({ok:true});});
app.get('/api/admin/session',(req,res)=>{try{const t=req.cookies?.br_session; const p=t&&jwt.verify(t,process.env.SESSION_SECRET);res.json({authenticated:p?.role==='admin'});}catch{res.json({authenticated:false});}});
app.get('/api/admin/data',admin,async(req,res)=>{try{const [draft,published]=await Promise.all([getData('draft'),getData('published')]);res.json({draft,published});}catch(e){res.status(500).json({error:'تعذر تحميل البيانات'});}});
app.put('/api/admin/draft',admin,async(req,res)=>{try{if(!req.body||typeof req.body!=='object'||JSON.stringify(req.body).length>900000)return res.status(400).json({error:'Invalid or oversized data'});await saveData('draft',req.body);res.json({ok:true,message:'Draft saved'});}catch(e){res.status(500).json({error:'تعذر حفظ المسودة'});}});
app.post('/api/admin/publish',admin,async(req,res)=>{try{const d=await getData('draft');d.publishedAt=new Date().toISOString();const {error:historyError}=await supabase.from('content_versions').insert({content:d,created_by:'admin'});if(historyError)throw historyError;await saveData('published',d);res.json({ok:true,publishedAt:d.publishedAt});}catch(e){res.status(500).json({error:'تعذر نشر التغييرات. تأكد من تشغيل تحديث قاعدة البيانات.'});}});
app.get('/api/admin/versions',admin,async(req,res)=>{const {data,error}=await supabase.from('content_versions').select('id,created_at,created_by').order('id',{ascending:false}).limit(50);if(error)return res.status(500).json({error:'تعذر تحميل سجل النسخ'});res.json(data||[]);});
app.post('/api/admin/versions/:id/restore',admin,async(req,res)=>{try{const {data,error}=await supabase.from('content_versions').select('content').eq('id',req.params.id).single();if(error||!data?.content)return res.status(404).json({error:'النسخة غير موجودة'});await saveData('draft',data.content);res.json({ok:true});}catch(e){res.status(500).json({error:'تعذر استرجاع النسخة'});}});
app.post('/api/admin/payments/:type/:id/review',admin,async(req,res)=>{const table=req.params.type==='order'?'orders':req.params.type==='reservation'?'reservations':null;const status=['accepted','rejected'].includes(req.body?.status)?req.body.status:null;if(!table||!status)return res.status(400).json({error:'Invalid payment review'});const {error}=await supabase.from(table).update({payment_status:status,status:status==='accepted'?'confirmed':'pending'}).eq('id',req.params.id);if(error)return res.status(500).json({error:'تعذر تحديث حالة الأداء'});res.json({ok:true});});
app.post('/api/admin/payment-proof-sign',admin,async(req,res)=>{try{const {filename,contentType,entityType,entityId}=req.body||{};if(!['image/jpeg','image/png','image/webp','application/pdf'].includes(contentType)||!['order','reservation'].includes(entityType)||!/^\d+$/.test(String(entityId)))return res.status(400).json({error:'Invalid proof upload'});const ext=contentType==='application/pdf'?'.pdf':contentType==='image/png'?'.png':contentType==='image/webp'?'.webp':'.jpg';const objectName=`${entityType}/${entityId}/${crypto.randomBytes(16).toString('hex')}${ext}`;const {data,error}=await supabase.storage.from('payment-proofs').createSignedUploadUrl(objectName);if(error)throw error;const table=entityType==='order'?'orders':'reservations';const {error:updateError}=await supabase.from(table).update({payment_status:'proof_submitted',payment_proof_path:objectName,payment_method:'bank_transfer'}).eq('id',entityId);if(updateError)throw updateError;res.json({signedUrl:data.signedUrl,token:data.token,path:objectName});}catch(e){res.status(500).json({error:'تعذر تجهيز رفع وصل التحويل'});}});
app.get('/api/admin/payment-proof/:type/:id',admin,async(req,res)=>{const table=req.params.type==='order'?'orders':req.params.type==='reservation'?'reservations':null;if(!table)return res.status(400).json({error:'Invalid type'});const {data,error}=await supabase.from(table).select('payment_proof_path').eq('id',req.params.id).single();if(error||!data?.payment_proof_path)return res.status(404).json({error:'وصل الأداء غير موجود'});const {data:signed,error:e}=await supabase.storage.from('payment-proofs').createSignedUrl(data.payment_proof_path,90);if(e)return res.status(500).json({error:'تعذر فتح الوصل'});res.json({url:signed.signedUrl});});
app.get('/api/site',async(req,res)=>{try{res.json(await getData('published'));}catch(e){res.status(500).json({error:'تعذر تحميل الموقع'});}});

app.post('/api/admin/upload-sign',admin,async(req,res)=>{
  try {
    const {filename,contentType}=req.body||{};
    const allowed=['image/jpeg','image/png','image/webp','video/mp4','video/webm'];
    if(!allowed.includes(contentType)) return res.status(400).json({error:'صيغة الملف غير مدعومة'});
    const ext=(String(filename||'').match(/\\.[a-z0-9]+$/i)||[''])[0].toLowerCase();
    const objectName=crypto.randomBytes(16).toString('hex')+ext;
    const {data,error}=await supabase.storage.from(BUCKET).createSignedUploadUrl(objectName);
    if(error) throw error;
    const pub=supabase.storage.from(BUCKET).getPublicUrl(objectName).data.publicUrl;
    res.json({signedUrl:data.signedUrl,token:data.token,path:objectName,publicUrl:pub});
  } catch(e){res.status(500).json({error:'تعذر تجهيز رابط رفع آمن'});}
});
app.post('/api/admin/upload',admin,(req,res)=>upload.array('files',12)(req,res,async err=>{
  if(err)return res.status(400).json({error:err.message});
  try {
    const files=[];
    for(const f of (req.files||[])) {
      const ext=(f.originalname.match(/\.[a-z0-9]+$/i)||[''])[0].toLowerCase();
      const name=crypto.randomBytes(16).toString('hex')+ext;
      const {error}=await supabase.storage.from(BUCKET).upload(name,f.buffer,{contentType:f.mimetype,upsert:false});
      if(error)throw error;
      const {data}=supabase.storage.from(BUCKET).getPublicUrl(name);
      files.push({name:f.originalname,url:data.publicUrl,type:f.mimetype,size:f.size,storageName:name});
    }
    res.json({files});
  } catch(e){res.status(500).json({error:'تعذر رفع الملفات إلى التخزين السحابي'});}
}));
app.get('/api/admin/media',admin,async(req,res)=>{
  const {data,error}=await supabase.storage.from(BUCKET).list('',{limit:1000,sortBy:{column:'created_at',order:'desc'}});
  if(error)return res.status(500).json({error:'تعذر تحميل الوسائط'});
  const files=(data||[]).filter(x=>x.name).map(x=>{const {data:u}=supabase.storage.from(BUCKET).getPublicUrl(x.name);return {name:x.name,url:u.publicUrl,type:x.metadata?.mimetype||(/\.mp4$|\.webm$/i.test(x.name)?'video/mp4':'image/webp'),size:x.metadata?.size||0};});
  res.json({files});
});
app.delete('/api/admin/media/:name',admin,async(req,res)=>{
  const name=req.params.name.split('/').pop();
  const {error}=await supabase.storage.from(BUCKET).remove([name]);
  if(error)return res.status(500).json({error:'تعذر حذف الملف'});
  res.json({ok:true});
});
app.get('/api/admin/orders',admin,async(req,res)=>{
  const {data,error}=await supabase.from('orders').select('*').order('id',{ascending:false}).limit(250);
  if(error)return res.status(500).json({error:'تعذر تحميل الطلبات'});
  res.json(data||[]);
});
app.get('/api/admin/reservations',admin,async(req,res)=>{
  const cutoff=new Date(Date.now()-7*86400000).toISOString().slice(0,10);
  const {data,error}=await supabase.from('reservations').select('*').gte('date',cutoff).order('date').order('time');
  if(error)return res.status(500).json({error:'تعذر تحميل الحجوزات'});
  res.json(data||[]);
});
app.patch('/api/admin/reservations/:id',admin,async(req,res)=>{
  const status=['pending','confirmed','rejected','cancelled'].includes(req.body?.status)?req.body.status:null;
  if(!status)return res.status(400).json({error:'Invalid status'});
  const {error}=await supabase.from('reservations').update({status}).eq('id',req.params.id);
  if(error)return res.status(500).json({error:'تعذر تحديث الحجز'});
  res.json({ok:true});
});

app.post('/api/reservations',publicActionLimiter,async(req,res)=>{
  try {
    const d=await getData(); const {name,phone,date,time,guests,zone='inside',items=[]}=req.body||{};
    if(!name||!phone||!Array.isArray(items)||!items.length||!validISODate(date)||!/^([01]\d|2[0-3]):[0-5]\d$/.test(time)||!Number.isInteger(Number(guests))||guests<1||guests>60||!withinWindow(date))
      return res.status(400).json({error:'تأكد من المعلومات. الحجز متاح لليوم والستة أيام القادمة فقط.'});
    const z=d.settings.zones.find(x=>x.id===zone&&x.enabled);
    if(!z)return res.status(400).json({error:'المنطقة غير متاحة حالياً'});
    const safe=safeItems(items,d); const duration=Math.max(30,Math.min(360,Number(d.settings.reservationDuration)||120));
    const {data,error}=await supabase.rpc('create_restaurant_reservation',{
      p_name:String(name).slice(0,100),p_phone:String(phone).slice(0,30),p_date:date,p_time:time,
      p_duration:duration,p_guests:Number(guests),p_zone:zone,p_items:safe,p_total:totalFor(safe,d)
    });
    if(error) return res.status(error.message?.includes('CAPACITY')?409:400).json({error:error.message?.includes('CAPACITY')?'عذراً، السعة ممتلئة في هذا التوقيت. اختَر وقتاً آخر.':'تعذر تسجيل الحجز'});
    res.json({ok:true,id:data,status:'pending'});
  } catch(e){res.status(400).json({error:e.message||'طلب غير صالح'});}
});

app.post('/api/orders',publicActionLimiter,async(req,res)=>{
  try {
    const {name,phone,address,items}=req.body||{};
    if(!name||!phone||!address||!Array.isArray(items)||!items.length||items.length>40)return res.status(400).json({error:'معلومات الطلب ناقصة'});
    const d=await getData(); const lat=Number(req.body.latitude),lng=Number(req.body.longitude);
    if(req.body.latitude===null||req.body.latitude===''||req.body.longitude===null||req.body.longitude===''||!Number.isFinite(lat)||!Number.isFinite(lng)||Math.abs(lat)>90||Math.abs(lng)>180)return res.status(400).json({error:'خاص تحديد موقع التوصيل'});
    if(d.settings.latitude==null||d.settings.longitude==null||!Number.isFinite(Number(d.settings.latitude))||!Number.isFinite(Number(d.settings.longitude)))return res.status(503).json({error:'خاص الإدارة تضبط إحداثيات المطعم الدقيقة قبل تفعيل التوصيل'});
    const url=`https://router.project-osrm.org/route/v1/driving/${d.settings.longitude},${d.settings.latitude};${lng},${lat}?overview=false`;
    const response=await fetch(url,{signal:AbortSignal.timeout(9000)}); if(!response.ok)throw new Error('Routing unavailable');
    const route=await response.json(); const km=route.code==='Ok'?route.routes?.[0]?.distance/1000:NaN;
    if(!Number.isFinite(km))return res.status(400).json({error:'تعذر حساب مسار التوصيل'});
    if(km>d.settings.deliveryMaxKm)return res.status(403).json({error:`عنوانك خارج نطاق التوصيل (${km.toFixed(1)} كم)`});
    const safe=safeItems(items,d); const total=totalFor(safe,d,true);
    const {data,error}=await supabase.from('orders').insert({name:String(name).slice(0,100),phone:String(phone).slice(0,30),address:String(address).slice(0,300),items:safe,total}).select('id').single();
    if(error)throw error;
    res.json({ok:true,id:data.id,distanceKm:Number(km.toFixed(2))});
  } catch(e){res.status(502).json({error:e.message==='Routing unavailable'?'خدمة حساب الطريق غير متاحة حالياً':(e.message||'تعذر تسجيل الطلب')});}
});
app.get('/health',(req,res)=>res.json({ok:true}));
app.use((err,req,res,next)=>{res.status(400).json({error:err.message||'Bad request'});});
module.exports = app;
