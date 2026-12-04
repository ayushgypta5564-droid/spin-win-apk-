import { createClient } from "npm:@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

function json(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return json({ error: "Method not allowed" }, 405);

  const url = Deno.env.get("SUPABASE_URL");
  const anonKey = Deno.env.get("SUPABASE_ANON_KEY");
  const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!url || !anonKey || !serviceKey) return json({ error: "Server configuration incomplete" }, 500);

  const authHeader = req.headers.get("Authorization") || "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : "";
  if (!token) return json({ error: "Authentication required" }, 401);

  const caller = createClient(url, anonKey, {
    global: { headers: { Authorization: `Bearer ${token}` } },
    auth: { persistSession: false, autoRefreshToken: false },
  });
  const admin = createClient(url, serviceKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });

  const { data: authData, error: authError } = await caller.auth.getUser(token);
  if (authError || !authData.user) return json({ error: "Invalid session" }, 401);

  let body: { business_id?: string };
  try { body = await req.json(); } catch { return json({ error: "Invalid JSON body" }, 400); }
  const businessId = String(body.business_id || "").trim();
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(businessId)) {
    return json({ error: "Valid business_id is required" }, 400);
  }

  const { data: business, error: businessError } = await admin
    .from("businesses")
    .select("id, business_name")
    .eq("id", businessId)
    .eq("owner_id", authData.user.id)
    .maybeSingle();
  if (businessError) return json({ error: "Unable to verify business ownership" }, 500);
  if (!business) return json({ error: "Business not found or access denied" }, 403);

  const { data: userData, error: userError } = await admin.auth.admin.getUserById(authData.user.id);
  if (userError || !userData.user) return json({ error: "Unable to load account metadata" }, 500);
  const appMetadata = { ...(userData.user.app_metadata || {}), active_business_id: businessId };
  const { error: updateError } = await admin.auth.admin.updateUserById(authData.user.id, {
    app_metadata: appMetadata,
  });
  if (updateError) return json({ error: "Unable to set active business context" }, 500);

  return json({ ok: true, business_id: business.id, business_name: business.business_name });
});
