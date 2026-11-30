-- S4-T3: register the root portal's server-only session client.
-- The PHP endpoint is deployed before this migration, while the existing
-- browser auth path remains active. This is additive and can be disabled by
-- setting either this client or session_exchange_enabled to false.

insert into public.grameee_session_exchange_clients (
  client_id,
  audience,
  redirect_uris,
  client_secret_hash,
  enabled
)
values (
  'grameee-root',
  'grameee.org',
  array['https://grameee.org/api/session/callback']::text[],
  '046668973399de52138e7ebdf8292768b25ca75052cff1d9f1cce0eeca62ed5e',
  true
)
on conflict (client_id) do update
set audience = excluded.audience,
    redirect_uris = excluded.redirect_uris,
    client_secret_hash = excluded.client_secret_hash,
    enabled = excluded.enabled,
    updated_at = now();

update public.grameee_security_flags
set enabled = true,
    user_message = 'Cross-application session exchange is enabled for registered server clients.',
    updated_at = now()
where flag_key = 'session_exchange_enabled';
