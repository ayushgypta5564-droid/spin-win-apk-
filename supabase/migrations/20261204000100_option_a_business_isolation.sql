-- Option A: bind every authenticated data request to one server-selected business.
-- The active_business_id claim is written only by the service-role Edge Function.
-- Do not apply to production until the matching frontend and Edge Function are deployed together.

create or replace function private.active_business_id()
returns uuid
language sql
stable
security invoker
set search_path = ''
as $$
  select nullif(auth.jwt() -> 'app_metadata' ->> 'active_business_id', '')::uuid;
$$;

revoke all on function private.active_business_id() from public;
grant usage on schema private to authenticated;
grant execute on function private.active_business_id() to authenticated;

-- Business directory remains owner-scoped so the owner can choose among their businesses.
-- Mutations to a business's settings are restricted to the currently selected business.
drop policy if exists "Active owners can update own business" on public.businesses;
create policy "Selected active owner can update business"
on public.businesses for update to authenticated
using (
  owner_id = (select auth.uid())
  and id = (select private.active_business_id())
  and private.business_subscription_valid(id)
)
with check (
  owner_id = (select auth.uid())
  and id = (select private.active_business_id())
  and private.business_subscription_valid(id)
);

-- Products: isolate every operation to the signed active-business claim.
drop policy if exists "Active owners can read own products" on public.products;
drop policy if exists "Active owners can insert own products" on public.products;
drop policy if exists "Active owners can update own products" on public.products;
drop policy if exists "Active owners can delete own products" on public.products;

create policy "Selected business owner reads products"
on public.products for select to authenticated
using (
  business_id = (select private.active_business_id())
  and exists (select 1 from public.businesses b where b.id = products.business_id and b.owner_id = (select auth.uid()))
  and private.business_subscription_valid(business_id)
);
create policy "Selected business owner inserts products"
on public.products for insert to authenticated
with check (
  business_id = (select private.active_business_id())
  and exists (select 1 from public.businesses b where b.id = products.business_id and b.owner_id = (select auth.uid()))
  and private.business_subscription_valid(business_id)
);
create policy "Selected business owner updates products"
on public.products for update to authenticated
using (
  business_id = (select private.active_business_id())
  and exists (select 1 from public.businesses b where b.id = products.business_id and b.owner_id = (select auth.uid()))
  and private.business_subscription_valid(business_id)
)
with check (
  business_id = (select private.active_business_id())
  and exists (select 1 from public.businesses b where b.id = products.business_id and b.owner_id = (select auth.uid()))
  and private.business_subscription_valid(business_id)
);
create policy "Selected business owner deletes products"
on public.products for delete to authenticated
using (
  business_id = (select private.active_business_id())
  and exists (select 1 from public.businesses b where b.id = products.business_id and b.owner_id = (select auth.uid()))
  and private.business_subscription_valid(business_id)
);

-- Spin records: visible only in the selected business context.
drop policy if exists "Active owners read own spin records" on public.spin_sessions;
create policy "Selected business owner reads spin records"
on public.spin_sessions for select to authenticated
using (
  business_id = (select private.active_business_id())
  and exists (select 1 from public.businesses b where b.id = spin_sessions.business_id and b.owner_id = (select auth.uid()))
  and private.business_subscription_valid(business_id)
);

-- Private assets are partitioned by business ID in the first storage path segment.
drop policy if exists "Active owners read own assets" on storage.objects;
drop policy if exists "Active owners upload own assets" on storage.objects;
drop policy if exists "Active owners update own assets" on storage.objects;
drop policy if exists "Active owners delete own assets" on storage.objects;

create policy "Selected business owner reads assets"
on storage.objects for select to authenticated
using (
  bucket_id = 'business-assets'
  and (storage.foldername(name))[1] = (select private.active_business_id())::text
  and exists (
    select 1 from public.businesses b
    where b.id::text = (storage.foldername(objects.name))[1]
      and b.owner_id = (select auth.uid())
  )
  and private.business_subscription_valid(((storage.foldername(name))[1])::uuid)
);
create policy "Selected business owner uploads assets"
on storage.objects for insert to authenticated
with check (
  bucket_id = 'business-assets'
  and (storage.foldername(name))[1] = (select private.active_business_id())::text
  and exists (
    select 1 from public.businesses b
    where b.id::text = (storage.foldername(objects.name))[1]
      and b.owner_id = (select auth.uid())
  )
  and private.business_subscription_valid(((storage.foldername(name))[1])::uuid)
);
create policy "Selected business owner updates assets"
on storage.objects for update to authenticated
using (
  bucket_id = 'business-assets'
  and (storage.foldername(name))[1] = (select private.active_business_id())::text
  and exists (
    select 1 from public.businesses b
    where b.id::text = (storage.foldername(objects.name))[1]
      and b.owner_id = (select auth.uid())
  )
  and private.business_subscription_valid(((storage.foldername(name))[1])::uuid)
)
with check (
  bucket_id = 'business-assets'
  and (storage.foldername(name))[1] = (select private.active_business_id())::text
  and exists (
    select 1 from public.businesses b
    where b.id::text = (storage.foldername(objects.name))[1]
      and b.owner_id = (select auth.uid())
  )
  and private.business_subscription_valid(((storage.foldername(name))[1])::uuid)
);
create policy "Selected business owner deletes assets"
on storage.objects for delete to authenticated
using (
  bucket_id = 'business-assets'
  and (storage.foldername(name))[1] = (select private.active_business_id())::text
  and exists (
    select 1 from public.businesses b
    where b.id::text = (storage.foldername(objects.name))[1]
      and b.owner_id = (select auth.uid())
  )
  and private.business_subscription_valid(((storage.foldername(name))[1])::uuid)
);


-- Customer payment approval is a SECURITY DEFINER RPC and bypasses table RLS.
-- Bind it explicitly to the selected business to prevent cross-business actions.
create or replace function public.approve_customer_payment(p_session_token uuid, p_decision text)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_session public.spin_sessions%rowtype;
  v_owner uuid;
begin
  if auth.uid() is null then
    return jsonb_build_object('error', 'Login required');
  end if;
  if p_decision not in ('approved', 'rejected') then
    return jsonb_build_object('error', 'Invalid decision');
  end if;
  select * into v_session
  from public.spin_sessions
  where session_token = p_session_token
  for update;
  if not found then
    return jsonb_build_object('error', 'Session not found');
  end if;
  if v_session.business_id is distinct from private.active_business_id() then
    return jsonb_build_object('error', 'Switch to this business to review the payment');
  end if;
  select owner_id into v_owner from public.businesses where id = v_session.business_id;
  if v_owner is distinct from auth.uid() then
    return jsonb_build_object('error', 'Not authorized');
  end if;
  if not private.business_subscription_valid(v_session.business_id) then
    return jsonb_build_object('error', 'Shop subscription has expired. Renew to continue.');
  end if;
  if v_session.payment_status <> 'pending' then
    return jsonb_build_object('error', 'Payment already reviewed');
  end if;
  update public.spin_sessions
  set payment_status = p_decision,
      approved_at = case when p_decision = 'approved' then now() else null end,
      approved_by = auth.uid()
  where id = v_session.id;
  return jsonb_build_object('success', true, 'payment_status', p_decision);
end;
$function$;
