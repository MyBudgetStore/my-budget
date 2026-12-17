import { json, sha256, signToken } from "./_utils.js";
export async function onRequestPost({ request, env }) {
  if (!env.DB || !env.TOKEN_SECRET) return json({error:"الخادم غير مكتمل الإعداد"},500);
  let body; try { body = await request.json(); } catch { return json({error:"طلب غير صالح"},400); }
  const code = String(body.code || "").trim().toUpperCase();
  const deviceId = String(body.deviceId || "");
  if (!/^[A-Z0-9-]{6,40}$/.test(code) || !/^[A-Za-z0-9-]{12,100}$/.test(deviceId))
    return json({error:"كود التفعيل أو معرّف الجهاز غير صالح"},400);
  const hash = await sha256(code);
  // One atomic UPDATE reserves one of the two device slots. Existing devices can reactivate.
  const result = await env.DB.prepare(`
    UPDATE licenses
    SET device1 = CASE WHEN device1 = ? OR device2 = ? THEN device1
                       WHEN device1 IS NULL THEN ? ELSE device1 END,
        device2 = CASE WHEN device1 = ? OR device2 = ? THEN device2
                       WHEN device1 IS NOT NULL AND device2 IS NULL THEN ? ELSE device2 END
    WHERE code_hash = ? AND active = 1
      AND (device1 = ? OR device2 = ? OR device1 IS NULL OR device2 IS NULL)
  `).bind(deviceId,deviceId,deviceId,deviceId,deviceId,deviceId,hash,deviceId,deviceId).run();
  if (!result.meta?.changes) {
    const lic = await env.DB.prepare("SELECT active,device1,device2 FROM licenses WHERE code_hash=?").bind(hash).first();
    if (!lic || !lic.active) return json({error:"كود التفعيل غير صحيح أو تم إيقافه"},403);
    return json({error:"تم استخدام الكود على جهازين بالفعل"},403);
  }
  const token = await signToken({ codeHash:hash, deviceId, exp:Date.now()+30*24*60*60*1000 }, env.TOKEN_SECRET);
  return json({ok:true,token,message:"تم التفعيل بنجاح"});
}
