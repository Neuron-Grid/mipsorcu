CREATE UNIQUE INDEX task_operations_candidate_binding_uidx
    ON orchestrator.task_operations (operation_key, task_id, fencing_token, request_hash);

CREATE TABLE orchestrator.local_candidate_hints (
    operation_key uuid PRIMARY KEY,
    task_id uuid NOT NULL REFERENCES orchestrator.tasks (id),
    attempt integer NOT NULL CHECK (attempt >= 0),
    fencing_token bigint NOT NULL CHECK (fencing_token > 0),
    request_hash bytea NOT NULL CHECK (octet_length(request_hash) = 32),
    base_sha text NOT NULL CHECK (base_sha ~ '^[0-9a-f]{40}$'),
    parent_sha text NOT NULL CHECK (parent_sha ~ '^[0-9a-f]{40}$'),
    candidate_sha text NOT NULL CHECK (candidate_sha ~ '^[0-9a-f]{40}$'),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (operation_key, task_id, fencing_token, request_hash)
        REFERENCES orchestrator.task_operations (operation_key, task_id, fencing_token, request_hash)
);

ALTER TABLE orchestrator.local_candidate_hints ENABLE ROW LEVEL SECURITY;
ALTER TABLE orchestrator.local_candidate_hints FORCE ROW LEVEL SECURITY;
REVOKE ALL PRIVILEGES ON TABLE orchestrator.local_candidate_hints FROM PUBLIC;

DO $$
BEGIN
    EXECUTE format(
        'REVOKE ALL PRIVILEGES ON TABLE orchestrator.local_candidate_hints FROM %I',
        current_user
    );
    EXECUTE format(
        'GRANT SELECT, INSERT ON TABLE orchestrator.local_candidate_hints TO %I',
        current_user
    );
    EXECUTE format(
        'CREATE POLICY local_candidate_hints_owner_select ON orchestrator.local_candidate_hints FOR SELECT TO %I USING (current_user = %L)',
        current_user,
        current_user
    );
    EXECUTE format(
        'CREATE POLICY local_candidate_hints_owner_insert ON orchestrator.local_candidate_hints FOR INSERT TO %I WITH CHECK (current_user = %L)',
        current_user,
        current_user
    );
END;
$$;

COMMENT ON TABLE orchestrator.local_candidate_hints IS
    'Untrusted local candidate metadata bound to an implementation operation. This row is not proof of successful execution, authorization, or validator approval.';

COMMENT ON COLUMN orchestrator.local_candidate_hints.candidate_sha IS
    'Untrusted candidate identifier only; this value does not prove that content exists or passed local validation.';

COMMENT ON COLUMN orchestrator.local_candidate_hints.parent_sha IS
    'Untrusted direct-parent hint: task head SHA for a repair, otherwise policy base SHA. It is not authority or proof that the candidate descends from this commit.';
