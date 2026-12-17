// Deploy this file as the Supabase Edge Function named expiry-staff-create.
// This runs on the server. No privileged key is placed in the website.
import { createClient } from "npm:@supabase/supabase-js@2";

const allowedOrigin = "https://ryan98990.github.io";
const cors = {
  "Access-Control-Allow-Origin": allowedOrigin,
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Vary": "Origin",
  "Cache-Control": "no-store",
};
const reply = (code: string, status = 200) => new Response(JSON.stringify({ok: code === "ok", code}), {
  status, headers: {...cors, "Content-Type": "application/json"},
});
const envKey = (legacy: string, newer: string) => {
  const value = Deno.env.get(legacy);
  if (value) return value;
  try { return JSON.parse(Deno.env.get(newer) ?? "{}").default ?? ""; } catch { return ""; }
};
Deno.serve(async (req) => {
  if (req.headers.get("origin") && req.headers.get("origin") !== allowedOrigin) return reply("origin", 403);
  if (req.method === "OPTIONS") return new Response(null, {headers: cors});
  if (req.method !== "POST") return reply("method", 405);
  const bearer = req.headers.get("authorization") ?? "";
  if (!/^Bearer [^\s]+$/i.test(bearer)) return reply("unauthorized", 401);
  try {
    const url = Deno.env.get("SUPABASE_URL") ?? "";
    const publicKey = envKey("SUPABASE_ANON_KEY", "SUPABASE_PUBLISHABLE_KEYS");
    const serviceKey = envKey("SUPABASE_SERVICE_ROLE_KEY", "SUPABASE_SECRET_KEYS");
    if (!url || !publicKey || !serviceKey) return reply("not_configured", 503);
    const options = {auth: {autoRefreshToken: false, persistSession: false}};
    const caller = createClient(url, publicKey, {...options, global: {headers: {Authorization: bearer}}});
    // Validate the actual caller session, then check the server-owned administrator role.
    const {data: authData, error: authError} = await caller.auth.getUser(bearer.slice(7));
    if (authError || !authData.user) return reply("unauthorized", 401);
    const {data: permissions, error: permError} = await caller.rpc("get_expiry_permissions");
    if (permError || permissions?.admin !== true) return reply("forbidden", 403);
    const body = await req.json();
    const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
    const password = typeof body.password === "string" ? body.password : "";
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254 || password.length < 8 || password.length > 256) return reply("invalid_input", 400);
    for (const key of ["enabled", "add", "edit", "delete", "handle", "export"]) if (typeof body[key] !== "boolean") return reply("invalid_input", 400);
    const {data: staff, error: listError} = await caller.rpc("list_expiry_staff");
    if (listError || !Array.isArray(staff)) return reply("not_configured", 503);
    if (staff.some((entry) => entry.email === email)) return reply("already_member", 409);
    const service = createClient(url, serviceKey, options);
    const {data: created, error: createError} = await service.auth.admin.createUser({email,password,email_confirm:true});
    if (createError || !created.user) return reply("create_failed", 400);
    const {data: assigned, error: assignError} = await caller.rpc("save_expiry_staff", {
      p_email: email, p_enabled: body.enabled, p_add: body.add, p_edit: body.edit,
      p_delete: body.delete, p_handle: body.handle, p_export: body.export, p_new: true,
    });
    // Never delete or reset an existing account on failure. A newly created but
    // unassigned account stays blocked by RLS; the administrator may link it later.
    if (assignError || assigned !== true) return reply("created_not_linked", 409);
    return reply("ok");
  } catch { return reply("request_failed", 400); }
});
