import { json, verifyToken } from "./_utils.js";
export async function onRequestGet({ request, env }) {
  const token = (request.headers.get("Authorization") || "").replace(/^Bearer\s+/i,"");
  const payload = await verifyToken(token, env.TOKEN_SECRET);
  if (!payload) return json({active:false,error:"يلزم إعادة التفعيل"},401);
  const lic = await env.DB.prepare("SELECT active,device1,device2 FROM licenses WHERE code_hash=?").bind(payload.codeHash).first();
  if (!lic || !lic.active || (lic.device1 !== payload.deviceId && lic.device2 !== payload.deviceId))
    return json({active:false,error:"هذا التفعيل غير نشط"},403);
  return json({active:true});
}
