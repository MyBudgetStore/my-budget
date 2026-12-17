import { json, sha256, isAdmin, randomCode } from "../_utils.js";
export async function onRequest({request,env}) {
 if(!isAdmin(request,env)) return json({error:"غير مصرح"},401);
 if(request.method==="POST"){
  const code=randomCode(), hash=await sha256(code);
  await env.DB.prepare("INSERT INTO licenses(code_hash) VALUES(?)").bind(hash).run();
  return json({code,active:true,devices:0,created:true});
 }
 if(request.method==="GET"){
  const rows=await env.DB.prepare("SELECT id,created_at,active,(device1 IS NOT NULL)+(device2 IS NOT NULL) AS devices FROM licenses ORDER BY id DESC LIMIT 200").all();
  return json({licenses:rows.results||[]});
 }
 if(request.method==="DELETE"){
  let b;try{b=await request.json()}catch{return json({error:"طلب غير صالح"},400)}
  const id=Number(b.id);if(!Number.isInteger(id))return json({error:"معرّف غير صالح"},400);
  await env.DB.prepare("UPDATE licenses SET active=0 WHERE id=?").bind(id).run();
  return json({ok:true});
 }
 return json({error:"طريقة غير مدعومة"},405);
}
