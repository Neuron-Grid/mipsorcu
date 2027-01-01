//! Pure role-specific chrony argv declaration consistency. This is not
//! a launcher, proof of actual argv, or a qualified executable handle.

use super::{BAD, Checked, NtsRuntimeEntryKind, PinnedNtsRuntimeManifest};
use crate::native_nts_collector::{NtsChronyExecutable, NtsCollectorPlan};
use sha3::{Digest, Sha3_256};

const MAX_ARGS: usize = 14; // argv[0] + thirteen fixed monitor arguments
const MAX_ARG_BYTES: usize = 256;

/// Proposed argument vector, including argv[0], and exact executable
/// declaration. Fields are supplied claims, not authenticated runtime data.
#[derive(Clone, Copy)]
pub struct NtsChronyArgvClaim<'a> {
    pub role: NtsChronyExecutable,
    pub executable_path: &'a str,
    pub executable_sha3: [u8; 32],
    pub manifest_sha3: [u8; 32],
    pub argv: &'a [String],
}

fn valid_arg(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_ARG_BYTES && s.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

impl NtsChronyArgvClaim<'_> {
    /// Canonical static identifier; a trusted configuration must fix the
    /// expected pin separately, not derive it from the submitted claim.
    /// Digest equality is not proof these arguments will actually be used.
    pub fn digest(&self) -> Checked<[u8; 32]> {
        if self.executable_sha3 == [0; 32]
            || self.manifest_sha3 == [0; 32]
            || !super::path_valid(self.executable_path)
            || !valid_arg(self.executable_path)
            || self.argv.is_empty()
            || self.argv.len() > MAX_ARGS
            || self.argv.iter().any(|arg| !valid_arg(arg))
        {
            return Err(BAD);
        }
        let mut h = Sha3_256::new();
        h.update(b"mipsorcu/nts/chrony-argv/v1\0");
        h.update([match self.role {
            NtsChronyExecutable::Daemon => 1,
            NtsChronyExecutable::Monitor => 2,
        }]);
        h.update(self.manifest_sha3);
        h.update(self.executable_sha3);
        h.update((self.executable_path.len() as u64).to_le_bytes());
        h.update(self.executable_path.as_bytes());
        h.update((self.argv.len() as u64).to_le_bytes());
        for arg in self.argv {
            h.update((arg.len() as u64).to_le_bytes());
            h.update(arg.as_bytes());
        }
        Ok(h.finalize().into())
    }
}

impl PinnedNtsRuntimeManifest {
    /// Check independently selected role and pin against a proposed
    /// complete argv and executable declaration. Only the existing
    /// fixed daemon invocation and complete batch monitor are accepted.
    /// The manifest is parsed static data; this check does not open the
    /// path, validate its held FD, observe argv or authorize an operation.
    pub fn check_chrony_argv_claim(
        &self,
        plan: &NtsCollectorPlan,
        expected_role: NtsChronyExecutable,
        claim: &NtsChronyArgvClaim<'_>,
        expected_pin: [u8; 32],
    ) -> Checked<()> {
        let root = plan.command_dir().strip_suffix("/cmd").ok_or(BAD)?;
        let expected_path = format!("{root}/{}", expected_role.filename());
        let expected_executable = plan.executable_digest(expected_role);
        if root != self.collector_root()
            || plan.authority_digest() != self.collector_digest()
            || claim.role != expected_role
            || claim.executable_path != expected_path
            || claim.executable_sha3 != expected_executable
            || claim.manifest_sha3 != *self.digest()
            || expected_pin == [0; 32]
            || claim.digest()? != expected_pin
        {
            return Err(BAD);
        }
        let entry = self
            .entries()
            .iter()
            .find(|entry| entry.path() == expected_path)
            .ok_or(BAD)?;
        if !matches!(entry.kind(), NtsRuntimeEntryKind::File { mode: 0o555, sha3, .. } if *sha3 == expected_executable)
        {
            return Err(BAD);
        }
        let (argv0, args) = claim.argv.split_first().ok_or(BAD)?;
        if argv0 != &expected_path {
            return Err(BAD);
        }
        let matches = match expected_role {
            NtsChronyExecutable::Daemon => args == plan.daemon_args(),
            NtsChronyExecutable::Monitor => args == plan.monitor_batch_args(),
        };
        if !matches {
            return Err(BAD);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::{hash, tests as runtime_tests};
    use super::*;
    use std::path::Path;

    #[test]
    fn native_nts_chrony_argv_claim_binds_role_manifest_path_and_complete_vector() {
        let (collector, plan) = runtime_tests::fixture();
        let bytes = serde_json::to_vec(&runtime_tests::good(&collector, &plan)).unwrap();
        let manifest_pin = hash(&bytes);
        let manifest =
            PinnedNtsRuntimeManifest::parse(&bytes, manifest_pin, &collector, &plan).unwrap();

        // Independently specified literal synthetic vectors, not generated
        // via the plan methods under test.
        let daemon = [
            "/private/nts/chronyd",
            "-4",
            "-U",
            "-x",
            "-d",
            "-f",
            "/private/nts/chrony.conf",
            "-t",
            "90",
        ]
        .map(str::to_owned);
        let monitor = [
            "/private/nts/chronyc",
            "-n",
            "-c",
            "-h",
            "/private/nts/cmd/chronyd.sock",
            "-m",
            "tracking",
            "ntpdata",
            "authdata -a",
            "sources -a",
            "ntpdata",
            "authdata -a",
            "sources -a",
            "tracking",
        ]
        .map(str::to_owned);
        let fixed = [
            (
                NtsChronyExecutable::Daemon,
                "/private/nts/chronyd",
                hash(b"daemon"),
                daemon.as_slice(),
                [
                    162, 221, 201, 67, 35, 241, 189, 46, 225, 181, 172, 92, 176, 84, 40, 162, 90,
                    38, 177, 62, 150, 98, 164, 247, 158, 165, 209, 82, 46, 19, 148, 22,
                ],
            ),
            (
                NtsChronyExecutable::Monitor,
                "/private/nts/chronyc",
                hash(b"client"),
                monitor.as_slice(),
                [
                    187, 218, 129, 43, 2, 235, 17, 117, 11, 76, 82, 83, 182, 84, 228, 197, 79, 198,
                    80, 48, 33, 213, 210, 174, 99, 39, 25, 238, 180, 194, 177, 80,
                ],
            ),
        ];
        for (role, path, executable_sha3, argv, fixed_pin) in fixed {
            // Independently calculated Python hashlib/struct vectors for
            // fixed synthetic manifest identity. This also pins encoding.
            let fixed_claim = NtsChronyArgvClaim {
                role,
                executable_path: path,
                executable_sha3,
                manifest_sha3: [5; 32],
                argv,
            };
            assert_eq!(fixed_claim.digest().unwrap(), fixed_pin);

            // The full manifest is parsed by the production parser. The
            // expected synthetic pin comes from the literal declaration
            // above and exact independent fixture manifest bytes.
            let declaration = NtsChronyArgvClaim {
                role,
                executable_path: path,
                executable_sha3,
                manifest_sha3: manifest_pin,
                argv,
            };
            let pin = declaration.digest().unwrap();
            manifest
                .check_chrony_argv_claim(&plan, role, &declaration, pin)
                .unwrap();
            for bad_pin in [[0; 32], [9; 32]] {
                assert!(
                    manifest
                        .check_chrony_argv_claim(&plan, role, &declaration, bad_pin)
                        .is_err()
                );
            }
            let wrong_role = match role {
                NtsChronyExecutable::Daemon => NtsChronyExecutable::Monitor,
                NtsChronyExecutable::Monitor => NtsChronyExecutable::Daemon,
            };
            assert!(
                manifest
                    .check_chrony_argv_claim(&plan, wrong_role, &declaration, pin)
                    .is_err()
            );

            // Re-pin malformed but representable declarations to reach
            // semantic comparison rather than SHA3 mismatch alone.
            for bad in [
                NtsChronyArgvClaim {
                    role: wrong_role,
                    ..declaration
                },
                NtsChronyArgvClaim {
                    executable_path: "/usr/bin/chronyd",
                    ..declaration
                },
                NtsChronyArgvClaim {
                    executable_sha3: [8; 32],
                    ..declaration
                },
                NtsChronyArgvClaim {
                    manifest_sha3: [8; 32],
                    ..declaration
                },
            ] {
                assert!(
                    manifest
                        .check_chrony_argv_claim(&plan, role, &bad, bad.digest().unwrap())
                        .is_err()
                );
            }
            for path in [
                "chronyd",
                "/private/nts/../nts/chronyd",
                "/private/nts//chronyd",
            ] {
                let bad = NtsChronyArgvClaim {
                    executable_path: path,
                    ..declaration
                };
                assert!(bad.digest().is_err());
            }
            for candidate in [
                {
                    let mut a = argv.to_vec();
                    a[0] = "chronyd".into();
                    a
                },
                argv[..argv.len() - 1].to_vec(),
                {
                    let mut a = argv.to_vec();
                    a.swap(1, 2);
                    a
                },
                {
                    let mut a = argv.to_vec();
                    a[argv.len() - 1] = "different".into();
                    a
                },
                {
                    let mut a = argv.to_vec();
                    a.push("extra".into());
                    a
                },
            ] {
                let bad = NtsChronyArgvClaim {
                    argv: &candidate,
                    ..declaration
                };
                if let Ok(repin) = bad.digest() {
                    assert!(
                        manifest
                            .check_chrony_argv_claim(&plan, role, &bad, repin)
                            .is_err()
                    );
                } else {
                    assert!(
                        manifest
                            .check_chrony_argv_claim(&plan, role, &bad, pin)
                            .is_err()
                    );
                }
            }
            for invalid in ["", "a\0b", "a\nb", "a\tb", "日本語", &"x".repeat(257)] {
                let mut a = argv.to_vec();
                a[1] = invalid.into();
                let bad = NtsChronyArgvClaim {
                    argv: &a,
                    ..declaration
                };
                assert!(bad.digest().is_err());
            }

            let wrong_plan = collector.plan(Path::new("/private/other")).unwrap();
            assert!(
                manifest
                    .check_chrony_argv_claim(&wrong_plan, role, &declaration, pin)
                    .is_err()
            );
        }

        let path = "/private/nts/chronyc";
        let mut split = monitor.to_vec();
        split[8] = "authdata".into();
        split.insert(9, "-a".into());
        let split_claim = NtsChronyArgvClaim {
            role: NtsChronyExecutable::Monitor,
            executable_path: path,
            executable_sha3: hash(b"client"),
            manifest_sha3: manifest_pin,
            argv: &split,
        };
        // A split batch item must not be accepted by kernel argv semantics.
        assert!(split_claim.digest().is_err());
        split.pop();
        let split_bounded = NtsChronyArgvClaim {
            role: NtsChronyExecutable::Monitor,
            executable_path: path,
            executable_sha3: hash(b"client"),
            manifest_sha3: manifest_pin,
            argv: &split,
        };
        assert!(
            manifest
                .check_chrony_argv_claim(
                    &plan,
                    NtsChronyExecutable::Monitor,
                    &split_bounded,
                    split_bounded.digest().unwrap(),
                )
                .is_err()
        );
        let single = [
            path,
            "-n",
            "-c",
            "-h",
            "/private/nts/cmd/chronyd.sock",
            "tracking",
        ]
        .map(str::to_owned);
        let single_claim = NtsChronyArgvClaim {
            argv: &single,
            ..split_bounded
        };
        assert!(
            manifest
                .check_chrony_argv_claim(
                    &plan,
                    NtsChronyExecutable::Monitor,
                    &single_claim,
                    single_claim.digest().unwrap(),
                )
                .is_err()
        );
        let mut wrong_socket = monitor.clone();
        wrong_socket[4] = "127.0.0.1".into();
        let wrong_socket_claim = NtsChronyArgvClaim {
            argv: &wrong_socket,
            ..split_bounded
        };
        assert!(
            manifest
                .check_chrony_argv_claim(
                    &plan,
                    NtsChronyExecutable::Monitor,
                    &wrong_socket_claim,
                    wrong_socket_claim.digest().unwrap(),
                )
                .is_err()
        );
    }
}
