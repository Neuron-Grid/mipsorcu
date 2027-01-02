begin;
\ir _support/common.psql
select no_plan();
set local mipsorcu.audit_metadata_allowlist_mode = 'strict';

select *
from public.rpc_write_secret_version(
    '00000000-0000-4000-8000-000000000001',
    'encrypt_create',
    '550e8400-e29b-41d4-a716-446655440000',
    'f47ac10b-58cc-4372-a567-0e02b2c3d479',
    'confidential',
    'sbc-device-1',
    '2026-04-08T12:00:00Z',
    1,
    decode(repeat('aa', 32), 'hex'),
    decode(repeat('bb', 73), 'hex'),
    1,
    'xchacha20-poly1305',
    decode(repeat('01', 24), 'hex'),
    test_helpers.aad_context(
        '550e8400-e29b-41d4-a716-446655440000',
        1,
        'f47ac10b-58cc-4372-a567-0e02b2c3d479',
        'confidential',
        '2026-04-08T12:00:00Z'
    )
);



-- Each test exercises the effective public RPC (not only metadata helper functions).
-- Unique synthetic audit/request IDs, valid target from the fixture, a different actor for denial.
with cases(n, action, result, target, actor, metadata, expected, label) as (values
 (1, 'encrypt_create', 'failure', null, 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":"write_prepare_failed"}', 'ok', 'create before prepare: no version or target'),
 (2, 'encrypt_rotate', 'failure', null, 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":"write_secret_ref_resolution_failed"}', 'ok', 'unresolved rotate: no target'),
 (3, 'encrypt_rotate', 'failure', null, 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":"write_current_state_rejected","attempted_secret_id":"550e8400-e29b-41d4-a716-446655440000"}', 'ok', 'requested but untrusted rotate target is metadata only'),
 (4, 'encrypt_rotate', 'failure', '550e8400-e29b-41d4-a716-446655440000', 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":"write_retention_snapshot_fetch_failed"}', 'ok', 'confirmed owned rotate target'),
 (5, 'encrypt_create', 'failure', null, 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"version":1,"secret_version_id":"550e8400-e29b-41d4-a716-446655440001"}', 'ok', 'legacy prepared create failure remains valid'),
 (6, 'encrypt_rotate', 'failure', '550e8400-e29b-41d4-a716-446655440000', 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"version":2,"secret_version_id":"550e8400-e29b-41d4-a716-446655440001"}', 'ok', 'legacy prepared rotate failure remains valid'),
 (7, 'encrypt_rotate', 'failure', null, 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare"}', 'invalid_rpc_input', 'missing fixed error code'),
 (8, 'encrypt_rotate', 'failure', null, 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"verify","error_code":"write_prepare_failed"}', 'invalid_rpc_input', 'incorrect phase'),
 (9, 'encrypt_rotate', 'failure', null, 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":"untrusted_detail"}', 'invalid_rpc_input', 'non-allowlisted code'),
 (10, 'encrypt_rotate', 'failure', null, 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":"write_prepare_failed","version":2,"secret_version_id":"550e8400-e29b-41d4-a716-446655440001"}', 'invalid_rpc_input', 'no fabricated version pair'),
 (11, 'encrypt_rotate', 'failure', null, 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":"write_current_state_rejected","attempted_secret_id":"550E8400-E29B-41D4-A716-446655440000"}', 'invalid_rpc_input', 'attempted id canonical lowercase'),
 (12, 'encrypt_rotate', 'failure', null, 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":"write_current_state_rejected","attempted_secret_id":"550e8400-e29b-41d4-1716-446655440000"}', 'invalid_rpc_input', 'attempted id requires RFC variant'),
 (13, 'encrypt_rotate', 'failure', null, 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":"write_current_state_rejected","attempted_secret_id":"550e8400-e29b-31d4-a716-446655440000"}', 'invalid_rpc_input', 'attempted id requires version four'),
 (14, 'encrypt_create', 'failure', null, 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":"write_prepare_failed","attempted_secret_id":"550e8400-e29b-41d4-a716-446655440000"}', 'invalid_rpc_input', 'create cannot contain attempted id'),
 (15, 'encrypt_create', 'failure', '550e8400-e29b-41d4-a716-446655440000', 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":"write_prepare_failed"}', 'invalid_rpc_input', 'create cannot claim a target'),
 (16, 'encrypt_rotate', 'failure', '550e8400-e29b-41d4-a716-446655440000', 'f47ac10b-58cc-4372-a567-0e02b2c3d480', '{"phase":"pre_prepare","error_code":"write_prepare_failed"}', 'invalid_rpc_input', 'foreign owner cannot claim resolved target'),
 (17, 'encrypt_rotate', 'failure', '550e8400-e29b-41d4-a716-446655440000', null, '{"phase":"pre_prepare","error_code":"write_prepare_failed"}', 'invalid_rpc_input', 'resolved target requires actor'),
 (18, 'encrypt_rotate', 'failure', '550e8400-e29b-41d4-a716-446655440000', 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":"write_prepare_failed","attempted_secret_id":"550e8400-e29b-41d4-a716-446655440000"}', 'invalid_rpc_input', 'resolved and attempted mutually exclusive'),
 (19, 'encrypt_rotate', 'failure', null, 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":"write_prepare_failed","extra":"bad"}', 'invalid_rpc_input', 'unknown key rejected'),
 (20, 'encrypt_rotate', 'success', null, 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":"write_prepare_failed"}', 'invalid_rpc_input', 'phase cannot claim success'),
 (21, 'version_purge', 'failure', null, 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":"write_prepare_failed"}', 'invalid_rpc_input', 'purge not covered by new phase'),
 (22, 'encrypt_rotate', 'failure', null, 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":"write_authorization_failed"}', 'ok', 'authorization failure is fixed code'),
 (23, 'encrypt_rotate', 'failure', null, 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":"write_current_state_fetch_failed"}', 'ok', 'state fetch failure is fixed code'),
 (24, 'encrypt_rotate', 'failure', null, 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":null,"error_code":"write_prepare_failed"}', 'invalid_rpc_input', 'phase cannot be null'),
 (25, 'encrypt_rotate', 'failure', null, 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":1}', 'invalid_rpc_input', 'code must be string'),
 (26, 'encrypt_rotate', 'failure', null, 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":"write_current_state_rejected","attempted_secret_id":null}', 'invalid_rpc_input', 'explicit null attempted id rejected'),
 (27, 'encrypt_create', 'failure', null, 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":"write_secret_ref_resolution_failed"}', 'invalid_rpc_input', 'create cannot claim rotate stage write_secret_ref_resolution_failed'),
 (28, 'encrypt_create', 'failure', null, 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":"write_current_state_fetch_failed"}', 'invalid_rpc_input', 'create cannot claim rotate stage write_current_state_fetch_failed'),
 (29, 'encrypt_create', 'failure', null, 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":"write_current_state_rejected"}', 'invalid_rpc_input', 'create cannot claim rotate stage write_current_state_rejected'),
 (30, 'encrypt_create', 'failure', null, 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":"write_retention_snapshot_fetch_failed"}', 'invalid_rpc_input', 'create cannot claim rotate stage write_retention_snapshot_fetch_failed'),
 (31, 'encrypt_rotate', 'failure', '550e8400-e29b-41d4-a716-446655440000', 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":"write_secret_ref_resolution_failed"}', 'invalid_rpc_input', 'unresolved stage cannot claim target write_secret_ref_resolution_failed'),
 (32, 'encrypt_rotate', 'failure', '550e8400-e29b-41d4-a716-446655440000', 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":"write_current_state_fetch_failed"}', 'invalid_rpc_input', 'unresolved stage cannot claim target write_current_state_fetch_failed'),
 (33, 'encrypt_rotate', 'failure', '550e8400-e29b-41d4-a716-446655440000', 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":"write_current_state_rejected"}', 'invalid_rpc_input', 'unresolved stage cannot claim target write_current_state_rejected'),
 (34, 'encrypt_rotate', 'failure', '550e8400-e29b-41d4-a716-446655440000', 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":"write_authorization_failed"}', 'invalid_rpc_input', 'unresolved stage cannot claim target write_authorization_failed'),
 (35, 'encrypt_rotate', 'failure', null, 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":"write_secret_ref_resolution_failed","attempted_secret_id":"550e8400-e29b-41d4-a716-446655440000"}', 'invalid_rpc_input', 'attempted id impossible at stage write_secret_ref_resolution_failed'),
 (36, 'encrypt_rotate', 'failure', null, 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":"write_retention_snapshot_fetch_failed","attempted_secret_id":"550e8400-e29b-41d4-a716-446655440000"}', 'invalid_rpc_input', 'attempted id impossible at stage write_retention_snapshot_fetch_failed'),
 (37, 'encrypt_rotate', 'failure', null, 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":"write_prepare_failed","attempted_secret_id":"550e8400-e29b-41d4-a716-446655440000"}', 'invalid_rpc_input', 'attempted id impossible at stage write_prepare_failed'),
 (38, 'encrypt_rotate', 'failure', null, 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":"write_retention_snapshot_fetch_failed"}', 'invalid_rpc_input', 'resolved rotate stage requires target write_retention_snapshot_fetch_failed'),
 (39, 'encrypt_rotate', 'failure', null, 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":"write_prepare_failed"}', 'invalid_rpc_input', 'resolved rotate stage requires target write_prepare_failed'),
 (40, 'encrypt_rotate', 'failure', null, 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":"write_current_state_fetch_failed","attempted_secret_id":"550e8400-e29b-41d4-a716-446655440000"}', 'ok', 'unresolved rotation may record attempted id write_current_state_fetch_failed'),
 (41, 'encrypt_rotate', 'failure', null, 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":"write_current_state_rejected","attempted_secret_id":"550e8400-e29b-41d4-a716-446655440000"}', 'ok', 'unresolved rotation may record attempted id write_current_state_rejected'),
 (42, 'encrypt_rotate', 'failure', null, 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":"write_authorization_failed","attempted_secret_id":"550e8400-e29b-41d4-a716-446655440000"}', 'ok', 'unresolved rotation may record attempted id write_authorization_failed'),
 (43, 'encrypt_rotate', 'failure', '550e8400-e29b-41d4-a716-446655440000', 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":"write_prepare_failed"}', 'ok', 'authorized rotate prepare failure target'),
 (44, 'encrypt_create', 'failure', null, 'f47ac10b-58cc-4372-a567-0e02b2c3d479', '{"phase":"pre_prepare","error_code":"write_authorization_failed"}', 'ok', 'create authorization failure valid')
)
select is(test_helpers.try_append_audit_event(
  ('10000000-0000-4000-8000-' || lpad(n::text,12,'0'))::uuid,
  ('20000000-0000-4000-8000-' || lpad(n::text,12,'0'))::uuid,
  actor::uuid,null,action,target::uuid,result,null,
  metadata::jsonb || '{"source_event_at":"2026-04-08T12:00:00Z"}'::jsonb), expected,label)
from cases order by n;
select is((select count(*) from public.audit_events where id::text like '10000000-0000-4000-8000-%'),13::bigint,'only thirteen valid events persisted');
set local mipsorcu.audit_metadata_allowlist_mode = 'warning';
select is(test_helpers.try_append_audit_event(
 '30000000-0000-4000-8000-000000000001','20000000-0000-4000-8000-000000000001',null,null,
 'encrypt_rotate',null,'failure',null,'{"phase":"pre_prepare","error_code":"arbitrary","source_event_at":"2026-04-08T12:00:00Z"}'),
 'invalid_rpc_input','explicit new phase rejects invalid values even in warning mode');
select is(test_helpers.try_append_audit_event(
 '30000000-0000-4000-8000-000000000002','20000000-0000-4000-8000-000000000002',null,null,
 'encrypt_rotate',null,'failure',null,'{"source_event_at":"2026-04-08T12:00:00Z"}'),
 'ok','legacy phase-less warning behaviour unchanged');
select is(test_helpers.try_append_audit_event(
 '10000000-0000-4000-8000-000000000004','20000000-0000-4000-8000-000000000004',
 'f47ac10b-58cc-4372-a567-0e02b2c3d479',null,'encrypt_rotate','550e8400-e29b-41d4-a716-446655440000','failure',null,
 '{"phase":"pre_prepare","error_code":"write_retention_snapshot_fetch_failed","source_event_at":"2026-04-08T12:00:00Z"}'),
 'ok','exact resolved phase audit retry succeeds');
select is(test_helpers.try_append_audit_event(
 '10000000-0000-4000-8000-000000000004','20000000-0000-4000-8000-000000000004',
 'f47ac10b-58cc-4372-a567-0e02b2c3d479',null,'encrypt_rotate','550e8400-e29b-41d4-a716-446655440000','failure',null,
 '{"phase":"pre_prepare","error_code":"write_prepare_failed","source_event_at":"2026-04-08T12:00:00Z"}'),
 'audit_event_id_conflict','changed phase audit retry rejected');
select is(test_helpers.try_append_audit_event(
 '30000000-0000-4000-8000-000000000003','20000000-0000-4000-8000-000000000003',
 'f47ac10b-58cc-4372-a567-0e02b2c3d480',null,'encrypt_rotate','550e8400-e29b-41d4-a716-446655440000','failure',null,
 '{"phase":"pre_prepare","error_code":"write_prepare_failed","source_event_at":"2026-04-08T12:00:00Z"}'),
 'invalid_rpc_input','warning mode does not allow falsely resolved target');
select is(test_helpers.try_append_audit_event(
 '30000000-0000-4000-8000-000000000004','20000000-0000-4000-8000-000000000004',
 'f47ac10b-58cc-4372-a567-0e02b2c3d479',null,'encrypt_rotate','550e8400-e29b-41d4-a716-446655440000','failure',1,
 '{"phase":"pre_prepare","error_code":"write_prepare_failed","source_event_at":"2026-04-08T12:00:00Z"}'),
 'invalid_rpc_input','pre_prepare cannot invent key_version even in warning mode');
select is(test_helpers.try_append_audit_event(
 '30000000-0000-4000-8000-000000000005','20000000-0000-4000-8000-000000000005',
 'f47ac10b-58cc-4372-a567-0e02b2c3d479',null,'encrypt_rotate','550e8400-e29b-41d4-a716-446655440000','failure',1,
 '{"version":2,"secret_version_id":"550e8400-e29b-41d4-a716-446655440001","source_event_at":"2026-04-08T12:00:00Z"}'),
 'ok','legacy prepared failure key_version remains valid');
select * from finish();
rollback;
