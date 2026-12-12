require('dotenv').config();
const { createClient } = require('@supabase/supabase-js');
const defaultData = require('../server/default-data');
(async()=>{
  if(!process.env.SUPABASE_URL || !process.env.SUPABASE_SERVICE_ROLE_KEY) throw new Error('Set SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY in .env');
  const sb=createClient(process.env.SUPABASE_URL,process.env.SUPABASE_SERVICE_ROLE_KEY,{auth:{persistSession:false}});
  const {error}=await sb.from('settings').upsert({id:1,draft:defaultData,published:defaultData},{onConflict:'id'});
  if(error) throw error;
  console.log('Default Coin De Marrakech settings inserted.');
})().catch(e=>{console.error(e.message);process.exit(1);});
