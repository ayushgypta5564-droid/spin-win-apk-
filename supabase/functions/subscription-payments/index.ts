import { createClient } from "npm:@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type, x-razorpay-signature, x-payment-mode",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

function json(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: { ...corsHeaders, "Content-Type": "application/json" } });
}
function hex(bytes: ArrayBuffer) {
  return [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function hmacHex(secret: string, message: string) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message)));
}
async function webhookEventKey(rawBody: string, razorpayEventId: unknown) {
  if (typeof razorpayEventId === "string" && razorpayEventId.trim()) return "rp:" + razorpayEventId.trim();
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(rawBody));
  return "sha256:" + hex(digest);
}
async function recordWebhookEvent(admin: any, rawBody: string, event: any, details: any) {
  const eventKey = await webhookEventKey(rawBody, event.id);
  const payment = event.payload?.payment?.entity ?? {};
  const invoice = event.payload?.invoice?.entity ?? {};
  const subscription = event.payload?.subscription?.entity ?? {};
  const amount = payment.amount ?? invoice.amount_paid ?? null;
  const row = {
    event_key: eventKey,
    razorpay_event_id: typeof event.id === "string" ? event.id : null,
    event_type: String(event.event ?? "unknown"),
    payment_mode: details.paymentMode ?? null,
    razorpay_subscription_id: details.subscriptionId ?? payment.subscription_id ?? invoice.subscription_id ?? subscription.id ?? null,
    razorpay_payment_id: details.paymentId ?? payment.id ?? invoice.payment_id ?? null,
    razorpay_invoice_id: details.invoiceId ?? payment.invoice_id ?? invoice.id ?? null,
    amount_paise: amount !== null && Number.isFinite(Number(amount)) ? Number(amount) : null,
    currency: payment.currency ?? invoice.currency ?? null,
    payment_status: payment.status ?? invoice.status ?? null,
    error_code: payment.error_code ?? null,
    error_description: payment.error_description ?? null,
    error_source: payment.error_source ?? null,
    error_step: payment.error_step ?? null,
    error_reason: payment.error_reason ?? null,
    signature_verified: true,
    razorpay_event_created_at: Number(event.created_at || 0) || null,
    processing_status: "received",
    safe_summary: {
      created_at: event.created_at ?? null,
      subscription_status: subscription.status ?? null,
      paid_count: subscription.paid_count ?? null,
      payment_method: payment.method ?? null
    }
  };
  const { error } = await admin.from("razorpay_webhook_events").insert(row);
  if (error && error.code === "23505") {
    const { data: existing, error: readError } = await admin.from("razorpay_webhook_events")
      .select("processing_status").eq("event_key", eventKey).maybeSingle();
    if (readError) throw new Error("Could not inspect duplicate webhook event: " + readError.message);
    if (existing && ["processed", "ignored"].includes(existing.processing_status)) return { eventKey, duplicate: true };
    const { error: retryError } = await admin.from("razorpay_webhook_events").update({
      processing_status: "received", processing_result: null, processed_at: null
    }).eq("event_key", eventKey);
    if (retryError) throw new Error("Could not reopen failed webhook for retry: " + retryError.message);
    return { eventKey, duplicate: false };
  }
  if (error) throw new Error("Webhook monitoring insert failed: " + error.message);
  return { eventKey, duplicate: false };
}
async function finishWebhookEvent(admin: any, eventKey: string, status: "processed" | "ignored" | "failed", result: string) {
  const { error } = await admin.from("razorpay_webhook_events").update({
    processing_status: status, processing_result: result.slice(0, 500), processed_at: new Date().toISOString()
  }).eq("event_key", eventKey);
  if (error) console.error("Webhook monitoring status update failed", error.message);
}
async function hasNewerSuccessfulWebhook(admin: any, subscriptionId: string, eventCreatedAt: unknown) {
  const incoming = Number(eventCreatedAt || 0);
  if (!incoming) return false;
  const { data, error } = await admin.from("razorpay_webhook_events")
    .select("razorpay_event_created_at")
    .eq("razorpay_subscription_id", subscriptionId)
    .in("event_type", ["subscription.charged"])
    .eq("processing_status", "processed")
    .order("razorpay_event_created_at", { ascending: false })
    .limit(1).maybeSingle();
  if (error) throw new Error("Could not check webhook event ordering: " + error.message);
  return Number(data?.razorpay_event_created_at || 0) > incoming;
}

function safeEqual(a: string, b: string) {
  if (a.length !== b.length) return false;
  let out = 0;
  for (let i = 0; i < a.length; i++) out |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return out === 0;
}
function planInfo(plan: unknown) {
  if (plan === "monthly") return { plan: "monthly", amount: 499, paise: 49900, days: 30 };
  if (plan === "yearly") return { plan: "yearly", amount: 4999, paise: 499900, days: 365 };
  return null;
}
function autoPlanInfo(plan: unknown) {
  if (plan === "monthly") return { plan:"monthly", code:"monthly_999", recurringAmount:999, recurringPaise:99900, upfrontAmount:499, upfrontPaise:49900, period:"monthly", days:30, totalCount:120 };
  if (plan === "yearly") return { plan:"yearly", code:"yearly_9999", recurringAmount:9999, recurringPaise:999900, upfrontAmount:0, upfrontPaise:0, period:"yearly", days:365, totalCount:10 };
  return null;
}
async function ensureRazorpayPlan(admin: any, mode: string, info: any, keyId: string, keySecret: string) {
  const { data: cached, error: cacheError } = await admin.from("razorpay_plan_catalog").select("razorpay_plan_id").eq("payment_mode",mode).eq("plan_code",info.code).maybeSingle();
  if (cacheError) throw new Error("Could not read Razorpay plan configuration");
  if (cached?.razorpay_plan_id) return cached.razorpay_plan_id;
  const response = await fetch("https://api.razorpay.com/v1/plans", {
    method:"POST",
    headers:{"Authorization":"Basic "+btoa(keyId+":"+keySecret),"Content-Type":"application/json"},
    body:JSON.stringify({period:info.period,interval:1,item:{name:info.plan==="monthly"?"Spin & Win Monthly AutoPay":"Spin & Win Yearly AutoPay",amount:info.recurringPaise,currency:"INR",description:info.plan==="monthly"?"₹999 every month after first month introductory payment of ₹499":"₹9,999 yearly recurring subscription"}})
  });
  const plan=await response.json();
  if(!response.ok || !plan.id) {
    console.error("Razorpay plan creation failed",plan);
    throw new Error("Razorpay AutoPay Plan create nahi ho paya. Dashboard/API settings check karein.");
  }
  const {error:insertError}=await admin.from("razorpay_plan_catalog").insert({payment_mode:mode,plan_code:info.code,razorpay_plan_id:plan.id,amount:info.recurringAmount,period:info.period,interval:1});
  if(insertError) {
    const {data:existing}=await admin.from("razorpay_plan_catalog").select("razorpay_plan_id").eq("payment_mode",mode).eq("plan_code",info.code).maybeSingle();
    if(existing?.razorpay_plan_id) return existing.razorpay_plan_id;
    throw new Error("Razorpay Plan bana, lekin database mein save nahi hua. Support se contact karein.");
  }
  return plan.id;
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return json({ error: "POST method required" }, 405);

  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  // Supabase's newer Edge Function defaults expose key dictionaries as JSON.
  // Keep compatibility with legacy single-key environment variables too.
  function defaultProjectKey(variable: string): string | undefined {
    const raw = Deno.env.get(variable);
    if (!raw) return undefined;
    try {
      const parsed = JSON.parse(raw);
      return typeof parsed?.default === "string" ? parsed.default : undefined;
    } catch {
      return undefined;
    }
  }
  const serviceKey =
    Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ??
    Deno.env.get("SUPABASE_SECRET_KEY") ??
    defaultProjectKey("SUPABASE_SECRET_KEYS");
  const anonKey =
    Deno.env.get("SUPABASE_ANON_KEY") ??
    Deno.env.get("SUPABASE_PUBLISHABLE_KEY") ??
    defaultProjectKey("SUPABASE_PUBLISHABLE_KEYS");
  const paymentMode = req.headers.get("x-payment-mode") === "test" ? "test" : "live";
  const razorpayKeyId = paymentMode === "test" ? Deno.env.get("RAZORPAY_TEST_KEY_ID") : Deno.env.get("RAZORPAY_KEY_ID");
  const razorpayKeySecret = paymentMode === "test" ? Deno.env.get("RAZORPAY_TEST_KEY_SECRET") : Deno.env.get("RAZORPAY_KEY_SECRET");
  const liveWebhookSecret = Deno.env.get("RAZORPAY_WEBHOOK_SECRET");
  const testWebhookSecret = Deno.env.get("RAZORPAY_TEST_WEBHOOK_SECRET");
  if (!supabaseUrl || !serviceKey || !anonKey || !razorpayKeyId || !razorpayKeySecret) {
    console.error("Subscription payment function is missing required server configuration");
    return json({ error: "Subscription payment setup incomplete. Contact administrator." }, 500);
  }

  const admin = createClient(supabaseUrl, serviceKey, { auth: { autoRefreshToken: false, persistSession: false } });

  // Razorpay webhook: subscription events use the exact mode-specific secret.
  if (req.headers.has("x-razorpay-signature")) {
    const rawBody = await req.text();
    const received = req.headers.get("x-razorpay-signature") ?? "";
    let event: any;
    try { event = JSON.parse(rawBody); } catch { return json({ error:"Invalid webhook JSON" },400); }

    console.info("Razorpay webhook received", {
      event: String(event.event ?? "unknown"),
      event_id: String(event.id ?? "unknown"),
      created_at: event.created_at ?? null
    });

    if (typeof event.event === "string" && event.event.startsWith("subscription.")) {
      const eventName = event.event;
      const subscriptionEntity = event.payload?.subscription?.entity;
      const subscriptionId = subscriptionEntity?.id;
      if (!subscriptionId) return json({ received:true, ignored:true });
      const {data:autoRow,error:autoError}=await admin.from("razorpay_auto_subscriptions").select("*").eq("razorpay_subscription_id",subscriptionId).maybeSingle();
      if(autoError) return json({error:"Could not locate AutoPay subscription"},500);
      if(!autoRow) return json({received:true,ignored:true});
      const webhookSecret = autoRow.payment_mode === "test" ? testWebhookSecret : liveWebhookSecret;
      if(!webhookSecret) return json({error:"Mode-specific Razorpay webhook secret is not configured"},500);
      const expected=await hmacHex(webhookSecret,rawBody);
      if(!safeEqual(expected,received)) {
        console.warn("Razorpay subscription webhook rejected: invalid signature", { event: eventName, event_id: event.id ?? null });
        return json({error:"Invalid webhook signature"},401);
      }
      console.info("Razorpay subscription webhook signature verified", {
        event: eventName, event_id: event.id ?? null, payment_mode: autoRow.payment_mode
      });
      let monitorRecord: any;
      try {
        monitorRecord = await recordWebhookEvent(admin, rawBody, event, {
          paymentMode: autoRow.payment_mode, subscriptionId, paymentId: event.payload?.payment?.entity?.id ?? null
        });
      } catch (monitorError) {
        console.error("Webhook event could not be recorded; refusing unmonitored processing", String(monitorError));
        return json({ error: "Webhook monitoring unavailable; event will be retried" }, 500);
      }
      if (monitorRecord.duplicate) return json({ received: true, duplicate: true, processed: true });

      const payment=event.payload?.payment?.entity;
      const paymentId=payment?.id ?? null;
      const status=String(subscriptionEntity.status ?? eventName.replace("subscription.",""));
      const {data:stateSync,error:updateError}=await admin.rpc("sync_razorpay_autopay_event_state",{
        p_subscription_id:subscriptionId,
        p_event_created_at:Number(event.created_at || 0) || null,
        p_razorpay_status:status,
        p_paid_count:Number(subscriptionEntity.paid_count ?? 0),
        p_next_charge_at:subscriptionEntity.charge_at ? new Date(Number(subscriptionEntity.charge_at)*1000).toISOString() : null
      });
      if(updateError || stateSync?.error) {
        console.error("Atomic AutoPay metadata sync failed",updateError?.message,stateSync?.error);
        return json({error:"Could not safely update AutoPay status; retry required"},500);
      }

      // subscription.authenticated confirms the first subscription payment/authentication
      // step, but Razorpay documents that this may be an authorization amount rather than
      // the actual subscription cycle charge. Do not grant app access here. Access is
      // activated only by a verified subscription.charged event with a captured payment.
      
      if (["subscription.pending", "subscription.halted", "subscription.cancelled", "subscription.completed"].includes(eventName) && autoRow.local_subscription_id) {
        // Serialize inactive lifecycle events against successful charges on the same
        // AutoPay row. This prevents a delayed pending/halted event from expiring access
        // after a newer captured renewal has already committed.
        const { data: inactiveResult, error: inactiveError } = await admin.rpc(
          "block_razorpay_autopay_after_inactive_event",
          { p_subscription_id: subscriptionId, p_event_created_at: Number(event.created_at || 0) || null }
        );
        if (inactiveError || inactiveResult?.error) {
          console.error("Atomic inactive AutoPay event handling failed", inactiveError?.message, inactiveResult?.error);
          return json({ error: "Could not safely apply inactive AutoPay state; retry required" }, 500);
        }
        if (inactiveResult?.access_blocked === false) {
          await finishWebhookEvent(admin, monitorRecord.eventKey, "ignored", String(inactiveResult.reason || "Newer successful charge exists"));
          return json({ received: true, ignored: true, reason: inactiveResult.reason || "newer_successful_charge" });
        }
      }

      if(eventName==="subscription.charged" && paymentId) {
        if(payment?.currency!=="INR" || payment?.status!=="captured") return json({error:"AutoPay payment is not captured in INR"},400);

        // The first successful charge may arrive before subscription.authenticated.
        // Activate access from this verified first charge rather than treating it as a renewal.
        if(!autoRow.first_payment_id) {
          const expectedFirstPaise=(autoRow.upfront_amount>0?autoRow.upfront_amount:autoRow.recurring_amount)*100;
          if(Number(payment.amount)!==expectedFirstPaise) return json({error:"First AutoPay payment amount mismatch"},400);
          const {data:activated,error:activationError}=await admin.rpc("activate_razorpay_autopay",{
            p_razorpay_subscription_id:subscriptionId,
            p_payment_id:paymentId,
            p_first_payment_amount:Math.round(Number(payment.amount)/100),
            p_access_days:autoRow.plan==="monthly"?30:365
          });
          if(activationError || activated?.error) {
            console.error("First AutoPay charge activation failed",activationError?.message,activated?.error);
            return json({error:"Could not activate first AutoPay payment"},500);
          }
          await finishWebhookEvent(admin, monitorRecord.eventKey, "processed", "subscription.charged: first payment activated");
          return json({received:true,processed:true,first_payment_activated:true});
        }

        // Treat a webhook retry for the original payment as already processed.
        if(autoRow.first_payment_id===paymentId) {
          await finishWebhookEvent(admin, monitorRecord.eventKey, "processed", "subscription.charged: original first payment already applied");
          return json({received:true,processed:true,already_processed:true});
        }

        const expectedPaise=autoRow.recurring_amount*100;
        if(Number(payment.amount)!==expectedPaise) return json({error:"Recurring payment amount mismatch"},400);
        const razorpayPeriodEnd=subscriptionEntity.current_end ? new Date(Number(subscriptionEntity.current_end)*1000).toISOString() : null;
        const {data:applied,error:applyError}=await admin.rpc("apply_razorpay_autopay_charge",{
          p_subscription_id:subscriptionId,
          p_payment_id:paymentId,
          p_amount:autoRow.recurring_amount,
          p_razorpay_period_end:razorpayPeriodEnd
        });
        if(applyError || applied?.error) {
          console.error("Atomic AutoPay renewal failed",applyError?.message,applied?.error);
          return json({error:"Could not safely process recurring payment"},500);
        }
      }
      await finishWebhookEvent(admin, monitorRecord.eventKey, "processed", eventName);
      return json({received:true,processed:true});
    }

    // A failed recurring AutoPay charge immediately blocks access (no grace period).
    // A later verified subscription.charged event reactivates access atomically.
    if (event.event === "payment.failed") {
      const failedPayment = event.payload?.payment?.entity;
      const directSubscriptionId = failedPayment?.subscription_id ?? null;
      const invoiceId = failedPayment?.invoice_id ?? null;

      // Verify the raw webhook body before using its identifiers to look up or mutate records.
      const matchedModes: string[] = [];
      if (testWebhookSecret && safeEqual(await hmacHex(testWebhookSecret, rawBody), received)) matchedModes.push("test");
      if (liveWebhookSecret && safeEqual(await hmacHex(liveWebhookSecret, rawBody), received)) matchedModes.push("live");
      if (matchedModes.length === 0) {
        console.warn("Razorpay payment.failed webhook rejected: invalid signature", { event_id: event.id ?? null });
        return json({ error: "Invalid webhook signature" }, 401);
      }
      if (matchedModes.length > 1) return json({ error: "Webhook secret matches multiple payment modes; refusing ambiguous event" }, 409);
      const verifiedMode = matchedModes[0];
      console.info("Razorpay payment.failed signature verified", {
        event_id: event.id ?? null, payment_mode: verifiedMode,
        has_invoice_id: !!invoiceId, has_direct_subscription_id: !!directSubscriptionId
      });
      let failedMonitor: any;
      try {
        failedMonitor = await recordWebhookEvent(admin, rawBody, event, {
          paymentMode: verifiedMode, subscriptionId: directSubscriptionId, paymentId: failedPayment?.id ?? null, invoiceId
        });
      } catch (monitorError) {
        console.error("Failed payment event could not be recorded; refusing unmonitored processing", String(monitorError));
        return json({ error: "Webhook monitoring unavailable; event will be retried" }, 500);
      }
      if (failedMonitor.duplicate) return json({ received: true, duplicate: true, processed: true });

      let subscriptionId = directSubscriptionId;
      if (!subscriptionId && invoiceId) {
        const invoiceKeyId = verifiedMode === "test" ? Deno.env.get("RAZORPAY_TEST_KEY_ID") : Deno.env.get("RAZORPAY_KEY_ID");
        const invoiceKeySecret = verifiedMode === "test" ? Deno.env.get("RAZORPAY_TEST_KEY_SECRET") : Deno.env.get("RAZORPAY_KEY_SECRET");
        if (!invoiceKeyId || !invoiceKeySecret) return json({ error: "Mode-specific Razorpay API credentials are not configured" }, 500);
        // Razorpay's invoice API can transiently return 5xx immediately after a
        // failed subscription charge. Retry short-lived upstream failures here
        // before asking Razorpay to redeliver the signed webhook.
        let invoice: any = null;
        let invoiceStatus = 0;
        for (let attempt = 1; attempt <= 3; attempt++) {
          let invoiceResponse: Response;
          try {
            invoiceResponse = await fetch("https://api.razorpay.com/v1/invoices/" + encodeURIComponent(String(invoiceId)), {
              headers: { "Authorization": "Basic " + btoa(invoiceKeyId + ":" + invoiceKeySecret) },
            });
          } catch (lookupError) {
            invoiceStatus = 0;
            console.warn("Razorpay invoice lookup network error", { attempt, event_id: event.id ?? null });
            if (attempt < 3) await new Promise((resolve) => setTimeout(resolve, attempt * 300));
            continue;
          }
          invoiceStatus = invoiceResponse.status;
          if (invoiceResponse.ok) {
            invoice = await invoiceResponse.json().catch(() => null);
            if (invoice) break;
          }
          console.warn("Razorpay invoice lookup attempt failed", {
            attempt, status: invoiceStatus, event_id: event.id ?? null
          });
          // Retry only rate limits and upstream/server failures. A 4xx response
          // is not transient and should be surfaced for webhook diagnostics.
          if (invoiceStatus < 500 && invoiceStatus !== 429) break;
          if (attempt < 3) await new Promise((resolve) => setTimeout(resolve, attempt * 300));
        }
        if (!invoice) {
          console.error("Razorpay invoice lookup exhausted retries for verified payment.failed event", invoiceStatus);
          return json({ error: "Could not resolve failed AutoPay invoice after retrying Razorpay API" }, 502);
        }
        subscriptionId = invoice?.subscription_id ?? null;
      }
      if (subscriptionId) {
        const { error: monitorLinkError } = await admin.from("razorpay_webhook_events")
          .update({ razorpay_subscription_id: subscriptionId })
          .eq("event_key", failedMonitor.eventKey);
        if (monitorLinkError) {
          console.error("Could not link failed payment webhook to its subscription", monitorLinkError.message);
          return json({ error: "Could not link failed webhook to subscription; retry required" }, 500);
        }
      }
      if (!subscriptionId) {
        console.warn("Razorpay payment.failed ignored: subscription could not be resolved", { event_id: event.id ?? null, payment_mode: verifiedMode });
        await finishWebhookEvent(admin, failedMonitor.eventKey, "ignored", "No subscription_id or resolvable invoice_id");
        return json({ received: true, ignored: true, reason: "No subscription_id or resolvable invoice_id" });
      }
      console.info("Razorpay payment.failed subscription resolved", { event_id: event.id ?? null, payment_mode: verifiedMode });

      const { data: failedAuto, error: failedLookupError } = await admin
        .from("razorpay_auto_subscriptions").select("*")
        .eq("razorpay_subscription_id", subscriptionId).maybeSingle();
      if (failedLookupError) return json({ error: "Could not locate failed AutoPay charge" }, 500);
      if (!failedAuto) {
        console.warn("Razorpay payment.failed ignored: no matching AutoPay record", { event_id: event.id ?? null, payment_mode: verifiedMode });
        await finishWebhookEvent(admin, failedMonitor.eventKey, "ignored", "No matching AutoPay record");
        return json({ received: true, ignored: true });
      }
      if (failedAuto.payment_mode !== verifiedMode) return json({ error: "Webhook payment mode does not match AutoPay record" }, 409);

      // Serialize failure blocking against successful charge processing using the
      // same AutoPay row lock used by apply_razorpay_autopay_charge.
      const { data: failureResult, error: failureBlockError } = await admin.rpc(
        "block_razorpay_autopay_after_failure",
        { p_subscription_id: subscriptionId, p_event_created_at: Number(event.created_at || 0) || null }
      );
      if (failureBlockError || failureResult?.error) {
        console.error("Atomic AutoPay failure handling failed", failureBlockError?.message, failureResult?.error);
        return json({ error: "Could not safely apply failed-payment access state; retry required" }, 500);
      }
      if (failureResult?.access_blocked === false) {
        await finishWebhookEvent(admin, failedMonitor.eventKey, "ignored", String(failureResult.reason || "Access block skipped"));
        return json({ received: true, ignored: true, reason: failureResult.reason || "newer_successful_charge" });
      }
      const { error: autoUpdateError } = await admin.from("razorpay_auto_subscriptions")
        .update({ updated_at: new Date().toISOString() }).eq("id", failedAuto.id);
      if (autoUpdateError) return json({ error: "Could not record failed AutoPay event" }, 500);
      console.warn("Razorpay payment.failed processed: subscription access blocked", {
        event_id: event.id ?? null, payment_mode: verifiedMode,
        local_subscription_linked: !!failedAuto.local_subscription_id
      });
      await finishWebhookEvent(admin, failedMonitor.eventKey, "processed", "payment.failed: subscription access blocked");
      return json({ received: true, processed: true, access_blocked: true, grace_period_days: 0 });
    }

    // Legacy one-time order webhooks remain supported for payments created before AutoPay migration.
    if (!liveWebhookSecret && !testWebhookSecret) return json({ error: "Webhook secret is not configured" }, 500);
    const candidates = await Promise.all([liveWebhookSecret, testWebhookSecret].filter(Boolean).map((secret) => hmacHex(secret!, rawBody)));
    if (!candidates.some((expected) => safeEqual(expected, received))) return json({ error: "Invalid webhook signature" }, 401);
    if (event.event !== "payment.captured" && event.event !== "order.paid") return json({ received: true, ignored: true });
    const payment = event.payload?.payment?.entity;
    const orderId = payment?.order_id;
    const paymentId = payment?.id;
    if (!orderId || !paymentId || payment?.status !== "captured") return json({ received: true, ignored: true });
    const { data: row, error } = await admin.from("subscription_payments").select("*").eq("razorpay_order_id", orderId).maybeSingle();
    if (error) return json({ error: "Could not locate subscription order" }, 500);
    if (!row) return json({ received: true, ignored: true });
    const info = planInfo(row.plan);
    if (!info || Number(payment.amount) !== info.paise || payment.currency !== "INR" || Number(row.amount) !== info.amount) {
      return json({ error: "Payment amount or currency mismatch" }, 400);
    }
    const result = await activateSubscription(admin, row, paymentId, info);
    return result.error ? json({ error: result.error }, 500) : json({ received: true, activated: true });
  }

  let body: any;
  try { body = await req.json(); } catch { return json({ error: "Request body must be valid JSON" }, 400); }
  // Retire legacy one-time checkout actions; signed legacy webhooks remain enabled for in-flight orders.
  if (body.action === "create_order" || body.action === "verify_payment") {
    return json({ error: "Legacy one-time subscription payments are disabled. Please use AutoPay subscription checkout." }, 410);
  }

  const authHeader = req.headers.get("Authorization") ?? "";
  const accessToken = authHeader.replace(/^Bearer\s+/i, "").trim();
  if (!accessToken) return json({ error: "Please login first" }, 401);
  const { data: authData, error: authError } = await admin.auth.getUser(accessToken);
  if (authError || !authData.user) return json({ error: "Login expired. Please login again." }, 401);
  const ownerId = authData.user.id;
  if (body.action === "get_webhook_admin_data") {
    const adminEmails = ["anshukumar94074@gmail.com"];
    const callerEmail = String(authData.user.email || "").toLowerCase();
    if (!adminEmails.includes(callerEmail)) return json({ error: "Admin access denied" }, 403);
    const [eventsResult, autoResult, healthResult] = await Promise.all([
      admin.from("razorpay_webhook_events").select("event_key,razorpay_event_id,event_type,payment_mode,razorpay_subscription_id,razorpay_payment_id,razorpay_invoice_id,amount_paise,currency,payment_status,error_code,error_description,error_source,error_step,error_reason,signature_verified,processing_status,processing_result,received_at,processed_at,razorpay_event_created_at").order("received_at", { ascending: false }).limit(100),
      admin.from("razorpay_auto_subscriptions").select("business_id,plan,payment_mode,razorpay_subscription_id,razorpay_status,recurring_amount,upfront_amount,first_payment_id,last_payment_id,paid_count,total_count,next_charge_at,local_subscription_id,updated_at").order("updated_at", { ascending: false }).limit(50),
      admin.from("razorpay_webhook_health").select("*")
    ]);
    if (eventsResult.error || autoResult.error || healthResult.error) {
      console.error("Webhook admin data query failed", eventsResult.error?.message, autoResult.error?.message, healthResult.error?.message);
      return json({ error: "Could not load webhook monitoring data" }, 500);
    }
    return json({ success: true, events: eventsResult.data || [], autopay: autoResult.data || [], health: healthResult.data || [] });
  }
  if (body.action === "get_autopay_diagnostic") {
    const adminEmails = ["anshukumar94074@gmail.com"];
    const callerEmail = String(authData.user.email || "").toLowerCase();
    if (!adminEmails.includes(callerEmail)) return json({ error: "Admin access denied" }, 403);
    const subscriptionId = String(body.razorpay_subscription_id || "").trim();
    if (!subscriptionId) return json({ error: "Razorpay subscription ID is required" }, 400);
    const { data: auto, error: autoError } = await admin.from("razorpay_auto_subscriptions")
      .select("business_id,plan,payment_mode,razorpay_subscription_id,razorpay_status,recurring_amount,upfront_amount,first_payment_id,last_payment_id,paid_count,total_count,next_charge_at,local_subscription_id,updated_at")
      .eq("razorpay_subscription_id", subscriptionId).maybeSingle();
    if (autoError) return json({ error: "Could not load AutoPay subscription" }, 500);
    if (!auto) return json({ error: "Subscription not found" }, 404);
    const [{ data: appSub, error: appError }, { data: events, error: eventsError }] = await Promise.all([
      admin.from("subscriptions").select("plan,amount,status,starts_at,expires_at,created_at").eq("id", auto.local_subscription_id).maybeSingle(),
      admin.from("razorpay_webhook_events").select("event_type,payment_mode,razorpay_payment_id,razorpay_invoice_id,amount_paise,currency,payment_status,error_code,error_description,error_source,error_step,error_reason,processing_status,processing_result,received_at,processed_at,razorpay_event_created_at").eq("razorpay_subscription_id", subscriptionId).order("received_at", { ascending: false }).limit(30)
    ]);
    if (appError || eventsError) return json({ error: "Could not load diagnostic history" }, 500);
    return json({ success: true, autopay: auto, app_subscription: appSub || null, events: events || [] });
  }
  if (body.action === "refresh_failed_payment_details") {
    const adminEmails = ["anshukumar94074@gmail.com"];
    const callerEmail = String(authData.user.email || "").toLowerCase();
    if (!adminEmails.includes(callerEmail)) return json({ error: "Admin access denied" }, 403);
    const { data: failedRows, error: failedRowsError } = await admin.from("razorpay_webhook_events")
      .select("event_key,razorpay_payment_id,payment_mode")
      .eq("event_type", "payment.failed")
      .eq("payment_mode", "test")
      .not("razorpay_payment_id", "is", null)
      .order("received_at", { ascending: false }).limit(30);
    if (failedRowsError) return json({ error: "Could not load failed payment records" }, 500);
    const keyId = Deno.env.get("RAZORPAY_TEST_KEY_ID");
    const keySecret = Deno.env.get("RAZORPAY_TEST_KEY_SECRET");
    if (!keyId || !keySecret) return json({ error: "Test API credentials are not configured" }, 500);
    const auth = "Basic " + btoa(keyId + ":" + keySecret);
    const results: any[] = [];
    for (const row of (failedRows || [])) {
      const response = await fetch("https://api.razorpay.com/v1/payments/" + encodeURIComponent(row.razorpay_payment_id), { headers: { Authorization: auth } });
      const payment = await response.json().catch(() => ({}));
      if (!response.ok || payment.id !== row.razorpay_payment_id) {
        results.push({ payment_id: row.razorpay_payment_id, updated: false, http_status: response.status });
        continue;
      }
      const update = {
        error_code: payment.error_code ?? null,
        error_description: payment.error_description ?? null,
        error_source: payment.error_source ?? null,
        error_step: payment.error_step ?? null,
        error_reason: payment.error_reason ?? null
      };
      const { error: updateError } = await admin.from("razorpay_webhook_events").update(update).eq("event_key", row.event_key);
      results.push({ payment_id: row.razorpay_payment_id, updated: !updateError, has_error_details: !!(update.error_code || update.error_description || update.error_reason) });
    }
    return json({ success: true, checked: results.length, updated: results.filter(x => x.updated).length, results });
  }
  const requestedBusinessId = String(body.business_id ?? "").trim();
  // Read the signed claim from the bearer JWT, not the mutable user profile returned by Auth.
  const jwtPayloadPart = accessToken.split(".")[1] || "";
  let tokenClaims: any = {};
  try {
    const normalizedPayload = jwtPayloadPart.replace(/-/g, "+").replace(/_/g, "/");
    tokenClaims = JSON.parse(atob(normalizedPayload.padEnd(Math.ceil(normalizedPayload.length / 4) * 4, "=")));
  } catch {
    return json({ error: "Invalid login token" }, 401);
  }
  const activeBusinessId = String(tokenClaims.app_metadata?.active_business_id ?? "").trim();
  if (!requestedBusinessId || !activeBusinessId || requestedBusinessId !== activeBusinessId) {
    return json({ error: "Select this business again before managing its subscription." }, 403);
  }
  let businessQuery = admin.from("businesses").select("id,business_name,owner_id,owner_name,phone").eq("owner_id", ownerId);
  if (requestedBusinessId) businessQuery = businessQuery.eq("id", requestedBusinessId);
  const { data: business, error: businessError } = await businessQuery.maybeSingle();
  if (businessError || !business) return json({ error: "Business account not found or does not belong to this login" }, 404);


  if (body.action === "get_subscription_pricing") {
    const [autoHistory, oneTimeHistory, subscriptionHistory] = await Promise.all([
      admin.from("razorpay_auto_subscriptions").select("id").eq("business_id", business.id).eq("plan", "monthly").not("first_payment_id", "is", null).limit(1),
      admin.from("subscription_payments").select("id").eq("business_id", business.id).eq("plan", "monthly").eq("payment_status", "paid").limit(1),
      admin.from("subscriptions").select("id").eq("business_id", business.id).eq("plan", "monthly").in("status", ["active", "expired"]).limit(1)
    ]);
    if (autoHistory.error || oneTimeHistory.error || subscriptionHistory.error) {
      return json({ error: "Could not check monthly introductory pricing" }, 500);
    }
    const introAlreadyUsed = !!(autoHistory.data?.length || oneTimeHistory.data?.length || subscriptionHistory.data?.length);
    return json({ success: true, monthly_first_amount: introAlreadyUsed ? 999 : 499, monthly_recurring_amount: 999, yearly_amount: 9999, introductory_price_available: !introAlreadyUsed });
  }

  if (body.action === "get_subscription_details") {
    const [{ data: subscriptions, error: subscriptionError }, { data: autopayRows, error: autopayError }] = await Promise.all([
      admin.from("subscriptions").select("plan,amount,status,starts_at,expires_at,created_at")
        .eq("business_id", business.id).order("created_at", { ascending: false }).limit(10),
      admin.from("razorpay_auto_subscriptions").select("plan,payment_mode,razorpay_plan_id,razorpay_subscription_id,razorpay_status,recurring_amount,upfront_amount,first_payment_id,first_paid_at,next_charge_at,paid_count,total_count,created_at")
        .eq("business_id", business.id).eq("payment_mode", paymentMode)
        .order("created_at", { ascending: false }).limit(20)
    ]);
    if (subscriptionError || autopayError) return json({ error: "Could not load subscription details" }, 500);
    const validMandates = (autopayRows || []).filter((row: any) =>
      row.first_payment_id && ["authenticated", "active"].includes(String(row.razorpay_status || "").toLowerCase())
    );
    const selectedAutoPay = validMandates[0] || (autopayRows || [])[0] || null;
    let razorpayCheck: any = null;
    if (selectedAutoPay?.razorpay_subscription_id) {
      try {
        const checkResponse = await fetch("https://api.razorpay.com/v1/subscriptions/" + encodeURIComponent(selectedAutoPay.razorpay_subscription_id), {
          headers: { "Authorization": "Basic " + btoa(razorpayKeyId + ":" + razorpayKeySecret) }
        });
        const razorpaySubscription = await checkResponse.json();
        razorpayCheck = {
          verified: checkResponse.ok && razorpaySubscription.id === selectedAutoPay.razorpay_subscription_id,
          status: razorpaySubscription.status || null,
          plan_id: razorpaySubscription.plan_id || null,
          charge_at: razorpaySubscription.charge_at ? new Date(Number(razorpaySubscription.charge_at) * 1000).toISOString() : null,
          current_end: razorpaySubscription.current_end ? new Date(Number(razorpaySubscription.current_end) * 1000).toISOString() : null,
          paid_count: Number(razorpaySubscription.paid_count || 0),
          total_count: Number(razorpaySubscription.total_count || selectedAutoPay.total_count || 0),
          error: checkResponse.ok ? null : (razorpaySubscription.error?.description || "Razorpay subscription status could not be verified")
        };
      } catch (checkError) {
        razorpayCheck = { verified: false, error: "Razorpay API check failed" };
      }
    }
    return json({
      success: true,
      payment_mode: paymentMode,
      subscription: (subscriptions || [])[0] || null,
      autopay: selectedAutoPay,
      razorpay_check: razorpayCheck
    });
  }

  // Recover a captured first AutoPay payment after the browser's original JWT expires.
  // This action still requires a fresh authenticated business session and independently
  // verifies both the Razorpay subscription and payment against Razorpay's API.
  if (body.action === "recover_autopay_activation") {
    const requestedSubscriptionId = String(body.razorpay_subscription_id ?? "");
    const paymentId = String(body.razorpay_payment_id ?? "");
    if (!paymentId) return json({ error: "Razorpay payment ID is required" }, 400);

    let candidatesQuery = admin.from("razorpay_auto_subscriptions").select("*")
      .eq("business_id", business.id).eq("payment_mode", paymentMode)
      .is("first_payment_id", null).order("created_at", { ascending: false }).limit(20);
    if (requestedSubscriptionId) candidatesQuery = candidatesQuery.eq("razorpay_subscription_id", requestedSubscriptionId);
    const { data: candidates, error: candidatesError } = await candidatesQuery;
    if (candidatesError || !candidates?.length) {
      return json({ error: "No pending AutoPay subscription was found for this business account and payment mode" }, 404);
    }

    const authHeaders = { "Authorization": "Basic " + btoa(razorpayKeyId + ":" + razorpayKeySecret) };
    let autoRow: any = null;
    let razorSub: any = null;
    let payment: any = null;
    let matchingInvoice: any = null;
    let lastMandateStatus = "not_found";
    const diagnostics: any[] = [];

    // Match the entered captured payment to the exact Razorpay invoice and subscription.
    // Do not assume the newest local subscription is the one that generated this payment.
    for (const candidate of candidates) {
      const [subResponse, paymentResponse, invoicesResponse] = await Promise.all([
        fetch("https://api.razorpay.com/v1/subscriptions/" + encodeURIComponent(candidate.razorpay_subscription_id), { headers: authHeaders }),
        fetch("https://api.razorpay.com/v1/payments/" + encodeURIComponent(paymentId), { headers: authHeaders }),
        fetch("https://api.razorpay.com/v1/invoices?subscription_id=" + encodeURIComponent(candidate.razorpay_subscription_id), { headers: authHeaders })
      ]);
      const [candidateSub, candidatePayment, invoiceCollection] = await Promise.all([
        subResponse.json(), paymentResponse.json(), invoicesResponse.json()
      ]);
      lastMandateStatus = String(candidateSub?.status || lastMandateStatus);
      const expectedFirstPaise = (Number(candidate.upfront_amount || 0) > 0
        ? Number(candidate.upfront_amount) : Number(candidate.recurring_amount)) * 100;
      const invoice = (invoiceCollection.items || []).find((item: any) =>
        item.payment_id === paymentId &&
        item.subscription_id === candidate.razorpay_subscription_id &&
        item.status === "paid" &&
        Number(item.amount_paid) === expectedFirstPaise
      );
      const paymentMatches = paymentResponse.ok && candidatePayment.id === paymentId &&
        candidatePayment.status === "captured" && candidatePayment.currency === "INR" &&
        Number(candidatePayment.amount) === expectedFirstPaise;
      // Razorpay's payment resource may omit subscription_id for invoice-backed
      // subscription charges. The paid invoice's payment_id + subscription_id
      // pair above is the authoritative link to this exact mandate.
      const mandateReady = subResponse.ok && candidateSub.id === candidate.razorpay_subscription_id &&
        ["authenticated", "active"].includes(String(candidateSub.status));
      diagnostics.push({
        local_subscription_id: candidate.id,
        razorpay_subscription_id: candidate.razorpay_subscription_id,
        mandate_status: candidateSub?.status || null,
        subscription_api_ok: subResponse.ok,
        payment_api_ok: paymentResponse.ok,
        payment_status: candidatePayment?.status || null,
        payment_amount: candidatePayment?.amount ?? null,
        payment_currency: candidatePayment?.currency || null,
        payment_subscription_id: candidatePayment?.subscription_id || null,
        invoice_api_ok: invoicesResponse.ok,
        invoices_for_subscription: (invoiceCollection.items || []).map((item: any) => ({
          id: item.id, status: item.status, payment_id: item.payment_id,
          subscription_id: item.subscription_id, amount_paid: item.amount_paid
        })),
        expected_first_payment_paise: expectedFirstPaise,
        payment_matches: paymentMatches,
        matching_invoice_found: !!invoice,
        mandate_ready: mandateReady
      });
      if (paymentMatches && invoice && mandateReady && invoicesResponse.ok) {
        autoRow = candidate;
        razorSub = candidateSub;
        payment = candidatePayment;
        matchingInvoice = invoice;
        break;
      }
    }

    if (!autoRow) {
      console.error("AutoPay recovery diagnostics", diagnostics);
      const diagnosticText = diagnostics.map((d: any) =>
        "Sub " + d.razorpay_subscription_id +
        ": mandate=" + d.mandate_status +
        ", paymentAPI=" + d.payment_api_ok +
        ", paymentStatus=" + d.payment_status +
        ", amountPaise=" + d.payment_amount +
        ", currency=" + d.payment_currency +
        ", paymentSub=" + (d.payment_subscription_id || "none") +
        ", invoiceAPI=" + d.invoice_api_ok +
        ", invoiceCount=" + d.invoices_for_subscription.length +
        ", matchingInvoice=" + d.matching_invoice_found
      ).join(" || ");
      return json({
        error: "No subscription activated. Do not pay again. " + diagnosticText,
        latest_mandate_status: lastMandateStatus,
        diagnostics
      }, 409);
    }
    const subscriptionId = autoRow.razorpay_subscription_id;

    const { data: activated, error: activationError } = await admin.rpc("activate_razorpay_autopay", {
      p_razorpay_subscription_id: subscriptionId,
      p_payment_id: paymentId,
      p_first_payment_amount: Math.round(Number(payment.amount) / 100),
      p_access_days: autoRow.plan === "monthly" ? 30 : 365
    });
    if (activationError || activated?.error) {
      console.error("Recovered AutoPay activation failed", activationError?.message, activated?.error);
      return json({ error: "Razorpay payment is verified, but local subscription activation failed. Contact support." }, 500);
    }
    await admin.from("razorpay_auto_subscriptions").update({
      razorpay_status: razorSub.status,
      paid_count: Math.max(1, Number(razorSub.paid_count || 0)),
      updated_at: new Date().toISOString()
    }).eq("id", autoRow.id);
    return json({ success: true, recovered: true, subscription: activated.subscription });
  }

  if (body.action === "create_autopay_subscription") {
    const info=autoPlanInfo(body.plan);
    if(!info) return json({error:"Choose a valid AutoPay plan"},400);
    // The ₹499 monthly introductory price is a one-time benefit per business.
    // If this business has ever completed a monthly subscription payment, every
    // later monthly signup starts at ₹999 and renews at ₹999.
    if(info.plan==="monthly") {
      const [autoHistory,oneTimeHistory,subscriptionHistory]=await Promise.all([
        admin.from("razorpay_auto_subscriptions").select("id").eq("business_id",business.id).eq("plan","monthly").not("first_payment_id","is",null).limit(1),
        admin.from("subscription_payments").select("id").eq("business_id",business.id).eq("plan","monthly").eq("payment_status","paid").limit(1),
        admin.from("subscriptions").select("id").eq("business_id",business.id).eq("plan","monthly").in("status",["active","expired"]).limit(1)
      ]);
      if(autoHistory.error||oneTimeHistory.error||subscriptionHistory.error) {
        console.error("Could not check monthly introductory eligibility",autoHistory.error?.message,oneTimeHistory.error?.message,subscriptionHistory.error?.message);
        return json({error:"Could not verify introductory pricing eligibility. Please try again."},500);
      }
      const introAlreadyUsed=!!(autoHistory.data?.length||oneTimeHistory.data?.length||subscriptionHistory.data?.length);
      if(introAlreadyUsed) {
        info.upfrontAmount=999;
        info.upfrontPaise=99900;
      }
    }
    if(paymentMode==="test" && !["bikiw97798@anonmart.com","xatic10708@afronewz.com","gifad64927@bankours.com","mindmotivemoney@gmail.com"].includes(String(authData.user.email||"").toLowerCase())) return json({error:"Test Mode is not enabled for this account"},403);
    if(paymentMode==="live" && Deno.env.get("RAZORPAY_LIVE_AUTOPAY_ENABLED")!=="true") return json({error:"Live AutoPay is not enabled yet. Please complete the test setup first."},403);
    const planId=await ensureRazorpayPlan(admin,paymentMode,info,razorpayKeyId,razorpayKeySecret);
    const payload:any={plan_id:planId,total_count:info.totalCount,quantity:1,customer_notify:true,notes:{business_id:business.id,plan:info.plan,payment_mode:paymentMode}};
    if(info.upfrontAmount>0) {
      payload.addons=[{item:{name:"First month introductory payment",amount:info.upfrontPaise,currency:"INR"}}];
      payload.start_at=Math.floor(Date.now()/1000)+30*24*60*60;
    }
    const response=await fetch("https://api.razorpay.com/v1/subscriptions",{
      method:"POST",headers:{"Authorization":"Basic "+btoa(razorpayKeyId+":"+razorpayKeySecret),"Content-Type":"application/json"},body:JSON.stringify(payload)
    });
    const razorSub=await response.json();
    if(!response.ok || !razorSub.id) {
      console.error("Razorpay subscription creation failed",razorSub);
      return json({error:"Razorpay AutoPay Subscription create nahi ho payi. Please try again."},502);
    }
    const {error:saveError}=await admin.from("razorpay_auto_subscriptions").insert({
      business_id:business.id,plan:info.plan,payment_mode:paymentMode,razorpay_plan_id:planId,
      razorpay_subscription_id:razorSub.id,razorpay_status:razorSub.status||"created",
      recurring_amount:info.recurringAmount,upfront_amount:info.upfrontAmount,total_count:info.totalCount,
      paid_count:Number(razorSub.paid_count||0),next_charge_at:razorSub.charge_at?new Date(Number(razorSub.charge_at)*1000).toISOString():null
    });
    if(saveError) {
      console.error("Could not save AutoPay subscription",saveError.message);
      await fetch("https://api.razorpay.com/v1/subscriptions/"+encodeURIComponent(razorSub.id)+"/cancel",{method:"POST",headers:{"Authorization":"Basic "+btoa(razorpayKeyId+":"+razorpayKeySecret),"Content-Type":"application/json"},body:JSON.stringify({cancel_at_cycle_end:0})});
      return json({error:"AutoPay Subscription save nahi ho payi. Support se contact karein."},500);
    }
    return json({success:true,key_id:razorpayKeyId,subscription_id:razorSub.id,plan:info.plan,first_amount:info.upfrontAmount||info.recurringAmount,recurring_amount:info.recurringAmount,currency:"INR",business_name:business.business_name,prefill:{name:String(business.owner_name||business.business_name||"").trim(),email:String(authData.user.email||"").trim().toLowerCase(),contact:String(business.phone||"").replace(/\\D/g,"").slice(-10)},description:info.plan==="monthly"?(info.upfrontAmount===499?"₹499 first month, then ₹999 every month":"₹999 monthly subscription"):"₹9,999 every year"});
  }

  if (body.action === "verify_autopay_subscription") {
    const subscriptionId=String(body.razorpay_subscription_id??"");
    const paymentId=String(body.razorpay_payment_id??"");
    const signature=String(body.razorpay_signature??"");
    if(!subscriptionId||!paymentId||!signature) return json({error:"AutoPay verification details missing"},400);
    const {data:autoRow,error:autoError}=await admin.from("razorpay_auto_subscriptions").select("*").eq("business_id",business.id).eq("razorpay_subscription_id",subscriptionId).maybeSingle();
    if(autoError||!autoRow) return json({error:"AutoPay Subscription not found"},404);
    const expected=await hmacHex(razorpayKeySecret,paymentId+"|"+subscriptionId);
    if(!safeEqual(expected,signature)) return json({error:"AutoPay signature verification failed"},400);
    const authResponse=await fetch("https://api.razorpay.com/v1/subscriptions/"+encodeURIComponent(subscriptionId),{headers:{"Authorization":"Basic "+btoa(razorpayKeyId+":"+razorpayKeySecret)}});
    const razorSub=await authResponse.json();
    if(!authResponse.ok || razorSub.id!==subscriptionId || !["authenticated","active"].includes(String(razorSub.status))) return json({error:"Razorpay AutoPay mandate is not authorized yet"},409);
    const [paymentResponse,invoicesResponse]=await Promise.all([
      fetch("https://api.razorpay.com/v1/payments/"+encodeURIComponent(paymentId),{headers:{"Authorization":"Basic "+btoa(razorpayKeyId+":"+razorpayKeySecret)}}),
      fetch("https://api.razorpay.com/v1/invoices?subscription_id="+encodeURIComponent(subscriptionId),{headers:{"Authorization":"Basic "+btoa(razorpayKeyId+":"+razorpayKeySecret)}})
    ]);
    const [payment,invoiceCollection]=await Promise.all([
      paymentResponse.json(),invoicesResponse.json()
    ]);
    const expectedAmount=(autoRow.upfront_amount>0?autoRow.upfront_amount:autoRow.recurring_amount)*100;
    const matchingInvoice=(invoiceCollection.items||[]).find((invoice:any)=>
      invoice.payment_id===paymentId &&
      invoice.subscription_id===subscriptionId &&
      invoice.status==="paid" &&
      Number(invoice.amount_paid)===expectedAmount
    );
    if(!paymentResponse.ok || payment.id!==paymentId || payment.status!=="captured" ||
       Number(payment.amount)!==expectedAmount || payment.currency!=="INR") {
      return json({error:"First AutoPay payment is not captured or amount does not match"},409);
    }
    // A captured payment alone is insufficient: require Razorpay's paid invoice
    // to link this exact payment to this exact subscription before granting access.
    if(!invoicesResponse.ok || !matchingInvoice) {
      return json({error:"Payment captured, but its paid invoice could not yet be linked to this AutoPay subscription. Do not pay again; wait for webhook or use payment recovery."},409);
    }
    const {data:activated,error:activationError}=await admin.rpc("activate_razorpay_autopay",{
      p_razorpay_subscription_id:subscriptionId,p_payment_id:paymentId,
      p_first_payment_amount:Math.round(Number(payment.amount)/100),p_access_days:autoRow.plan==="monthly"?30:365
    });
    if(activationError || activated?.error) {
      console.error("AutoPay activation RPC failed",activationError?.message,activated?.error);
      return json({error:"Payment authorized but local subscription activation failed. Please contact support."},500);
    }
    await admin.from("razorpay_auto_subscriptions").update({razorpay_status:razorSub.status,paid_count:Number(razorSub.paid_count||1)}).eq("id",autoRow.id);
    return json({success:true,subscription:activated.subscription,already_processed:activated.already_processed===true});
  }

  if (body.action === "create_order" || body.action === "verify_payment") { return json({ error: "Subscription payments require an approved AutoPay mandate. Please use the Monthly or Yearly AutoPay option." }, 400); }

  if (body.action === "create_order") {
    const info = planInfo(body.plan);
    if (!info) return json({ error: "Choose a valid subscription plan" }, 400);
    const receipt = "sw_" + crypto.randomUUID().replaceAll("-", "").slice(0, 20);
    const response = await fetch("https://api.razorpay.com/v1/orders", {
      method: "POST",
      headers: {
        "Authorization": "Basic " + btoa(razorpayKeyId + ":" + razorpayKeySecret),
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ amount: info.paise, currency: "INR", receipt, notes: { business_id: business.id, plan: info.plan } }),
    });
    const order = await response.json();
    if (!response.ok || !order.id) {
      console.error("Razorpay order creation failed", order);
      return json({ error: "Could not create Razorpay order. Please try again." }, 502);
    }
    const { error: insertError } = await admin.from("subscription_payments").insert({
      business_id: business.id, plan: info.plan, amount: info.amount,
      razorpay_order_id: order.id, payment_status: "pending",
    });
    if (insertError) {
      console.error("Could not save subscription order", insertError.message);
      return json({ error: "Could not save payment order. Please contact support." }, 500);
    }
    return json({ success: true, key_id: razorpayKeyId, order_id: order.id, amount: info.paise, currency: "INR", business_name: business.business_name, plan: info.plan });
  }

  if (body.action === "verify_payment") {
    const orderId = String(body.razorpay_order_id ?? "");
    const paymentId = String(body.razorpay_payment_id ?? "");
    const signature = String(body.razorpay_signature ?? "");
    if (!orderId || !paymentId || !signature) return json({ error: "Payment verification details missing" }, 400);
    const { data: row, error } = await admin.from("subscription_payments").select("*").eq("business_id", business.id).eq("razorpay_order_id", orderId).maybeSingle();
    if (error || !row) return json({ error: "Subscription order not found" }, 404);
    const expected = await hmacHex(razorpayKeySecret, orderId + "|" + paymentId);
    if (!safeEqual(expected, signature)) return json({ error: "Payment signature verification failed" }, 400);
    const check = await fetch("https://api.razorpay.com/v1/payments/" + encodeURIComponent(paymentId), {
      headers: { "Authorization": "Basic " + btoa(razorpayKeyId + ":" + razorpayKeySecret) },
    });
    const payment = await check.json();
    if (!check.ok || payment.order_id !== orderId || payment.status !== "captured") {
      return json({ error: "Payment is not captured yet. Please wait and retry." }, 409);
    }
    const info = planInfo(row.plan);
    if (!info || Number(payment.amount) !== info.paise || payment.currency !== "INR" || Number(row.amount) !== info.amount) {
      return json({ error: "Payment amount or currency mismatch" }, 400);
    }
    const result = await activateSubscription(admin, row, paymentId, info);
    return result.error ? json({ error: result.error }, 500) : json({ success: true, subscription: result.subscription });
  }

  return json({ error: "Unknown action" }, 400);
});

async function activateSubscription(admin: any, row: any, paymentId: string, _info: any) {
  const { data, error } = await admin.rpc("activate_subscription_payment", {
    p_order_id: row.razorpay_order_id,
    p_payment_id: paymentId,
  });
  if (error) {
    console.error("Atomic subscription activation failed:", error.message);
    return { error: "Could not safely activate subscription. Contact support." };
  }
  if (data?.error) return { error: String(data.error) };
  return { subscription: data?.subscription ?? null };
}
