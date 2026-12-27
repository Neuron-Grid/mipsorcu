# frozen_string_literal: true

require 'minitest/autorun'
require 'open3'
require 'json'
require 'fileutils'
require 'tmpdir'
require 'timeout'

# Checks the container runner's output and PostgreSQL isolation guards.
class OfflineContainerPolicyTest < Minitest::Test
  SCRIPT = File.expand_path('../test-orchestrator-offline-container.sh', __dir__)
  SOURCE = File.read(SCRIPT)
  CANDIDATE_RUST_CHECKS = File.read(File.expand_path('../../orchestrator/src/supervisor/validate_candidate_rust.sh', __dir__))
  CAPTURE_FUNCTION = SOURCE[/^capture_bounded\(\) \{.*?^\}/m]
  DOCKER_CONTROL_FUNCTION = SOURCE[/^bounded_docker_control\(\) \{.*?^\}/m]
  POSTGRES_READY_FUNCTION = SOURCE[/^    wait_for_test_postgres\(\) \{.*?^    \}/m]
  ENVIRONMENT_GUARD = SOURCE[/^assert_container_environment\(\) \{.*?^\}/m]
  POSTGRES_GUARD = SOURCE[/python3 - "\$postgres_host_config" <<'PY'\n(.*?)^PY$/m, 1]
  LIMIT = 4 * 1024 * 1024

  def test_candidate_rust_checks_cover_both_rust_crates_offline
    assert_includes CANDIDATE_RUST_CHECKS, '/source/Cargo.toml'
    assert_includes CANDIDATE_RUST_CHECKS, '/source/Cargo.lock'
    assert_includes CANDIDATE_RUST_CHECKS, '/source/orchestrator/Cargo.toml'
    assert_includes CANDIDATE_RUST_CHECKS, '/source/orchestrator/Cargo.lock'

    # The pinned cargo-fmt command lives in one shared guarded function.
    # Check both actual call sites (including root-only --all) and the
    # underlying command instead of counting duplicate command literals.
    assert_equal 1, CANDIDATE_RUST_CHECKS.scan('cargo +1.95.0 fmt').length
    assert_includes CANDIDATE_RUST_CHECKS, 'cargo +1.95.0 fmt --verbose "$@" -- --check'
    expected_fmt_calls = [
      'checked_fmt root --all --manifest-path /source/Cargo.toml || exit "$?"',
      'checked_fmt orchestrator --manifest-path /source/orchestrator/Cargo.toml || exit "$?"'
    ]
    assert_equal expected_fmt_calls, CANDIDATE_RUST_CHECKS.lines.grep(/^checked_fmt /).map(&:strip)
    assert_operator CANDIDATE_RUST_CHECKS.index(expected_fmt_calls.last), :<,
                    CANDIDATE_RUST_CHECKS.index('cargo +1.95.0 clippy')
    assert_includes CANDIDATE_RUST_CHECKS, 'RUSTFMT="$fmt_root/guard"'
    assert_includes CANDIDATE_RUST_CHECKS, 'fmt_config="$fmt_root/rustfmt.toml"'
    assert_includes CANDIDATE_RUST_CHECKS, '(umask 077; : > "$fmt_config") || exit 125'
    assert_includes CANDIDATE_RUST_CHECKS, '--config-path "$fmt_config"'
    assert_includes CANDIDATE_RUST_CHECKS, '[ ! -s "$fmt_config" ] || return 125'
    assert_equal 2, CANDIDATE_RUST_CHECKS.scan('cargo +1.95.0 clippy').length
    assert_equal 2, CANDIDATE_RUST_CHECKS.scan('cargo +1.95.0 test').length
    ['/source/Cargo.toml', '/source/orchestrator/Cargo.toml'].each do |manifest|
      assert_includes CANDIDATE_RUST_CHECKS, "--manifest-path #{manifest}"
    end
    assert_includes CANDIDATE_RUST_CHECKS, 'export CARGO_NET_OFFLINE=true'
    assert_includes CANDIDATE_RUST_CHECKS, '--locked'
    assert_includes CANDIDATE_RUST_CHECKS, 'exit 101'
  end

  def test_candidate_rust_checks_reject_cargo_configuration_in_both_crates
    ['/source/.cargo/config', '/source/.cargo/config.toml',
     '/source/orchestrator/.cargo/config', '/source/orchestrator/.cargo/config.toml'].each do |path|
      assert_includes CANDIDATE_RUST_CHECKS, path
    end
  end

  def test_candidate_rust_checks_require_no_lazy_fetch_git_support
    assert_includes CANDIDATE_RUST_CHECKS, 'git --no-lazy-fetch --version >/dev/null 2>&1 || exit 125'
  end

  def test_postgres_readiness_waits_past_socket_only_initialization
    script = <<~BASH
      #{POSTGRES_READY_FUNCTION}
      postgres_id=disposable
      tcp_probes=0
      bounded_docker_control() {
        case " $* " in
          *" -h 127.0.0.1 "*)
            tcp_probes=$((tcp_probes + 1))
            (( tcp_probes >= 2 ))
            ;;
          *) return 0 ;;
        esac
      }
      sleep() { :; }
      wait_for_test_postgres && test "$tcp_probes" -eq 2
    BASH
    _output, error, status = Open3.capture3('bash', '-c', script)

    assert status.success?, error
  end

  def test_capture_redacts_synthetic_secret
    output, _error, status = run_capture('prefix-secret-suffix', 'secret')

    assert status.success?
    assert_equal 'prefix-[REDACTED]-suffix', output
  end

  def test_capture_rejects_output_over_four_mib
    output, _error, status = run_capture('x' * (LIMIT + 1), '')

    refute status.success?
    assert_empty output
  end

  def test_capture_deadline_rejects_a_stream_that_never_closes
    command = "#{CAPTURE_FUNCTION}\ncapture_bounded '' 1"
    Open3.popen3('bash', '-c', command) do |input, _output, _error, wait|
      begin
        status = Timeout.timeout(5) { wait.value }
        refute status.success?
      ensure
        input.close
        begin
          Process.kill('KILL', wait.pid) if wait.alive?
        rescue Errno::ESRCH
          nil
        end
      end
    end
  end

  def test_bounded_docker_control_propagates_success_and_failure
    with_fake_docker do |directory|
      [0, 7].each do |exit_code|
        _output, _error, status = run_docker_control(directory, exit_code.to_s)

        assert_equal exit_code, status.exitstatus
      end
    end
  end

  def test_bounded_docker_control_kills_a_stalled_cli
    with_fake_docker do |directory|
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      _output, _error, status = run_docker_control(directory, 'hang')
      elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started

      assert_equal 124, status.exitstatus
      assert_operator elapsed, :<, 5
    end
  end

  def test_bounded_docker_control_rejects_zero_timeout
    with_fake_docker do |directory|
      _output, _error, status = run_docker_control(directory, '0', 0)

      assert_equal 125, status.exitstatus
    end
  end

  def test_bounded_docker_control_stops_its_child_on_termination
    with_fake_docker do |directory|
      pid_file = File.join(directory, 'pid')
      env = { 'PATH' => "#{directory}:#{ENV.fetch('PATH')}", 'TASK_FAKE_DOCKER_MODE' => 'hang',
              'TASK_FAKE_DOCKER_PIDFILE' => pid_file, 'task_docker_endpoint' => 'unix:///not-used' }
      command = "#{DOCKER_CONTROL_FUNCTION}\nbounded_docker_control 10 --exec"
      Open3.popen3(env, 'bash', '-c', command) do |input, _output, _error, wait|
        input.close
        begin
          Timeout.timeout(5) { sleep 0.02 until File.file?(pid_file) }
          child_pid = Integer(File.read(pid_file))
          Process.kill('TERM', wait.pid)
          assert_equal 143, Timeout.timeout(5) { wait.value }.exitstatus
          Timeout.timeout(5) do
            loop do
              begin
                Process.kill(0, child_pid)
              rescue Errno::ESRCH
                break
              end
              sleep 0.02
            end
          end
        ensure
          begin
            Process.kill('KILL', wait.pid) if wait.alive?
          rescue Errno::ESRCH
            nil
          end
        end
      end
    end
  end

  def test_postgres_guard_accepts_only_expected_host_limits
    _output, _error, status = run_postgres_guard(valid_host_config)

    assert status.success?
  end

  def test_postgres_guard_rejects_privileged_mode
    assert_guard_rejects(valid_host_config.merge('Privileged' => true))
  end

  def test_postgres_guard_rejects_host_mounts
    assert_guard_rejects(valid_host_config.merge('Binds' => ['/host:/container']))
  end

  def test_postgres_guard_rejects_resource_or_capability_changes
    assert_guard_rejects(valid_host_config.merge('Memory' => 1_073_741_824))
    cap_add = valid_host_config.fetch('CapAdd') + ['SYS_ADMIN']
    assert_guard_rejects(valid_host_config.merge('CapAdd' => cap_add))
  end

  def test_environment_guard_accepts_builder_and_isolated_runner_environments
    image = rust_image_environment
    build = image.reject { |entry| entry.start_with?('CARGO_HOME=') } +
            %w[HOME=/tmp CARGO_HOME=/tmp/cargo CARGO_TARGET_DIR=/tmp/target CARGO_NET_OFFLINE=true]
    assert run_environment_guard('build', image, build).last.success?
    assert run_environment_guard('runtime', image, image + ['HOME=/tmp']).last.success?
    assert run_environment_guard('runtime', image, image + ['HOME=/tmp'], security_options: ['no-new-privileges:true']).last.success?
    assert run_environment_guard('provider-fixtures', image, image + ['HOME=/tmp']).last.success?
    refute run_environment_guard('provider-fixtures', image, image + %w[HOME=/tmp PRIVATE_FIXTURE_KEY=synthetic]).last.success?
  end

  def test_environment_guard_rejects_unexpected_values_and_capabilities
    image = rust_image_environment
    env = image + ['HOME=/tmp']
    secret = 'PRIVATE_FIXTURE_KEY=synthetic-sensitive-value'
    altered = env.map { |entry| entry.start_with?('PATH=') ? 'PATH=/unexpected' : entry }
    [
      [env + [secret], {}],
      [env + ['HOME=/other'], {}],
      [altered, {}],
      [env, { caps: ['CAP_CHOWN'] }],
      [env, { cap_drops: [] }],
      [env, { security_options: ['seccomp'] }]
    ].each do |actual, options|
      output, error, status = run_environment_guard('runtime', image, actual, **options)
      refute status.success?
      assert_empty output
      refute_includes error, 'synthetic-sensitive-value'
    end
    refute run_environment_guard('runtime', image, env, matching_image: false).last.success?
  end

  def test_environment_guard_requires_exact_disposable_credentials
    password = 'a' * 48
    image = rust_image_environment
    url = "postgresql://orchestrator_test:#{password}@127.0.0.1:5432/orchestrator_test_mock"
    runner_env = image + ['HOME=/tmp', "MIPSORCU_ORCHESTRATOR_TEST_DATABASE_URL=#{url}"]
    assert run_environment_guard('postgres-runner', image, runner_env, credential: url).last.success?
    other_url = url.sub('orchestrator_test_mock', 'orchestrator_test_store')
    output, error, status = run_environment_guard('postgres-runner', image, runner_env, credential: other_url)
    refute status.success?
    assert_empty output
    refute_includes error, password

    pg_env = %w[PATH GOSU_VERSION LANG PG_MAJOR PG_VERSION PG_SHA256 DOCKER_PG_LLVM_DEPS PGDATA]
             .map { |key| "#{key}=image-default" }
    db_env = pg_env + ["POSTGRES_PASSWORD=#{password}"]
    assert run_environment_guard('postgres', pg_env, db_env, credential: password).last.success?
    refute run_environment_guard('postgres', pg_env, db_env, credential: 'b' * 48).last.success?
  end

  private

  def rust_image_environment
    %w[PATH=/usr/local/cargo/bin:/usr/bin RUSTUP_HOME=/usr/local/rustup
       CARGO_HOME=/usr/local/cargo RUST_VERSION=1.99.0]
  end

  def run_environment_guard(kind, image_env, actual_env, caps: nil, cap_drops: ['ALL'],
                            security_options: ['no-new-privileges'], credential: '', matching_image: true)
    raise 'Container environment guard was not found' unless ENVIRONMENT_GUARD

    Dir.mktmpdir('mipsorcu-fake-inspect-') do |directory|
      docker = File.join(directory, 'docker')
      File.write(docker, <<~BASH)
        #!/usr/bin/env bash
        case "$3" in
          image) printf '%s\\n' "$TASK_FAKE_IMAGE" ;;
          container) printf '%s\\n' "$TASK_FAKE_CONTAINER" ;;
          *) exit 1 ;;
        esac
      BASH
      FileUtils.chmod(0o700, docker)
      image_id = "sha256:#{'a' * 64}"
      actual_id = matching_image ? image_id : "sha256:#{'b' * 64}"
      env = {
        'PATH' => "#{directory}:#{ENV.fetch('PATH')}",
        'task_docker_endpoint' => 'unix:///not-used',
        'TASK_FAKE_IMAGE' => [image_id, image_env].map { |value| JSON.generate(value) }.join("\n"),
        'TASK_FAKE_CONTAINER' => [actual_id, actual_env, caps, cap_drops, security_options]
          .map { |value| JSON.generate(value) }.join("\n")
      }
      command = "#{ENVIRONMENT_GUARD}\ncredential=\"$(cat)\"\nassert_container_environment container \"$1\" image \"$credential\""
      Open3.capture3(env, 'bash', '-c', command, 'test', kind, stdin_data: credential)
    end
  end

  def run_capture(input, secret)
    raise 'capture_bounded function was not found' unless CAPTURE_FUNCTION

    command = "#{CAPTURE_FUNCTION}\ncapture_bounded \"$TASK_REDACT\""
    Open3.capture3({ 'TASK_REDACT' => secret }, 'bash', '-c', command, stdin_data: input)
  end

  def run_postgres_guard(config)
    raise 'PostgreSQL host config guard was not found' unless POSTGRES_GUARD

    Open3.capture3('python3', '-', JSON.generate(config), stdin_data: POSTGRES_GUARD)
  end

  def run_docker_control(directory, mode, timeout = 1)
    raise 'bounded Docker control function was not found' unless DOCKER_CONTROL_FUNCTION

    command = "#{DOCKER_CONTROL_FUNCTION}\nbounded_docker_control #{timeout}"
    Open3.capture3(
      { 'PATH' => "#{directory}:#{ENV.fetch('PATH')}", 'TASK_FAKE_DOCKER_MODE' => mode,
        'task_docker_endpoint' => 'unix:///not-used' },
      'bash', '-c', command
    )
  end

  def with_fake_docker
    Dir.mktmpdir('mipsorcu-fake-docker-') do |directory|
      docker = File.join(directory, 'docker')
      File.write(docker, <<~PYTHON)
        #!/usr/bin/env python3
        import os
        import signal
        import sys
        import time

        mode = os.environ['TASK_FAKE_DOCKER_MODE']
        pid_file = os.environ.get('TASK_FAKE_DOCKER_PIDFILE')
        if pid_file:
            temporary_pid_file = pid_file + '.tmp'
            with open(temporary_pid_file, 'w', encoding='ascii') as output:
                output.write(str(os.getpid()))
            os.replace(temporary_pid_file, pid_file)
        if mode == 'hang':
            signal.signal(signal.SIGALRM, signal.SIG_IGN)
            time.sleep(10)
        sys.exit(int(mode))
      PYTHON
      FileUtils.chmod(0o700, docker)
      yield directory
    end
  end

  def valid_host_config
    {
      'NanoCpus' => 1_000_000_000,
      'Memory' => 536_870_912,
      'PidsLimit' => 128,
      'Privileged' => false,
      'Binds' => [],
      'CapDrop' => ['ALL'],
      'CapAdd' => %w[CAP_CHOWN CAP_DAC_OVERRIDE CAP_SETGID CAP_SETUID],
      'SecurityOpt' => ['no-new-privileges']
    }
  end

  def assert_guard_rejects(config)
    _output, _error, status = run_postgres_guard(config)
    refute status.success?, "unsafe host config passed: #{config.keys.join(', ')}"
  end
end
