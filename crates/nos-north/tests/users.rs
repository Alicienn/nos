//! Locked acceptance tests (WP425T): server user base (`UserBase`) and `LocalAuthenticator` of `nos-north`
//! (WP402 contract, §2 and §7; `users.rs`).
//!
//! Written against the FINAL CONTRACT (`src/users.rs`): passwords `argon2id` (19,456 KiB,
//! 2 passes, parallelism 1, 16-byte salt, PHC format), unknown name = same computation as a
//! wrong password (`verification_count_argon2`), SSH public keys by fingerprint `SHA256:...`, file
//! `0600` reloaded by date and size, identity cache with hashed key.
//!
//! Rules of these tests:
//! - no password hard-coded: all are **generated in the test** (`random_hex`);
//! - the public keys `ssh-ed25519` are **built by the test** (`authorized_keys` format) from
//!   two public curve points (RFC 8032 test vectors, no secret);
//! - the counter `verification_count_argon2` is global to the process: **each test** takes the
//!   lock `ARGON2` so that no other computation skews a count;
//! - no duration test: only the cache test waits (1.6 s) for the deadline of a 1 s duration;
//! - the `argon2id` parameters of the contract are fixed (no constructor with reduced parameters
//!   in the WP402 API): the tests stay few in computations (the property runs 32 cases).

#[cfg(test)]
mod tests {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::io::Write;
    use std::net::{IpAddr, Ipv4Addr};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, MutexGuard, RwLock};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use nos_north::errors::NorthError;
    use nos_north::tls::{Authenticator, Listener, Method};
    use nos_north::users::{
        ARGON2_ITERATIONS, ARGON2_MEMORY_KIO, ARGON2_PARALLELISM, LocalAuthenticator, PASSWORD_MAX,
        UserBase, verification_count_argon2,
    };
    use proptest::prelude::{ProptestConfig, prop_assert, prop_assume, proptest};
    use sha2::{Digest, Sha256};

    const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    // ------------------------------------------------------------------ aides

    /// Shared test lock: `verification_count_argon2` is a process-wide counter;
    /// another test computing at the same time would skew an exact count.
    static ARGON2: Mutex<()> = Mutex::new(());

    fn lock_argon2() -> MutexGuard<'static, ()> {
        ARGON2.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Random hexadecimal text of `n` characters (clock, process, counter, system randomness).
    fn random_hex(n: usize) -> String {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let mut output = String::new();
        let mut turn = 0u64;
        while output.len() < n {
            let mut h = RandomState::new().build_hasher();
            h.write_u64(COUNTER.fetch_add(1, Ordering::SeqCst));
            h.write_u64(turn);
            h.write_u32(std::process::id());
            h.write_u128(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0),
            );
            output.push_str(&format!("{:016x}", h.finish()));
            turn += 1;
        }
        output.truncate(n);
        output
    }

    /// A test password, different on each call.
    fn password(label: &str) -> String {
        format!("{label}-{}", random_hex(12))
    }

    /// Unique temporary directory, removed on exit.
    struct Folder {
        path: PathBuf,
    }

    impl Folder {
        fn new() -> Folder {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "nos-wp425t-{}-{}-{}",
                std::process::id(),
                random_hex(8),
                COUNTER.fetch_add(1, Ordering::SeqCst)
            ));
            std::fs::create_dir_all(&path).unwrap();
            Folder { path }
        }

        fn base(&self) -> PathBuf {
            self.path.join("utilisateurs")
        }

        /// Contents of all files in the directory (database, lock, temporaries), concatenated.
        fn all_content(&self) -> Vec<u8> {
            let mut everything = Vec::new();
            for entry in std::fs::read_dir(&self.path).unwrap() {
                let path = entry.unwrap().path();
                if path.is_file() {
                    everything.extend(std::fs::read(&path).unwrap());
                }
            }
            everything
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn contains(bytes: &[u8], pattern: &str) -> bool {
        let m = pattern.as_bytes();
        !m.is_empty() && bytes.windows(m.len()).any(|f| f == m)
    }

    fn fingerprint_of(base: &UserBase, name: &str) -> Option<String> {
        base.fingerprint(name)
    }

    /// Checks a password against the current hash of `name` (unknown user: same cost, false).
    fn verified(base: &UserBase, name: &str, password: &str) -> bool {
        UserBase::verify_fingerprint(fingerprint_of(base, name).as_deref(), password)
    }

    fn base_with(name: &str, password: &str) -> UserBase {
        let mut base = UserBase::empty();
        base.create(name, password).unwrap();
        base
    }

    fn local_with_cache(
        password: &str,
        duration: Duration,
    ) -> (Arc<RwLock<UserBase>>, LocalAuthenticator) {
        let base = Arc::new(RwLock::new(UserBase::empty()));
        base.write().unwrap().create("alice", password).unwrap();
        let auth = LocalAuthenticator::new(base.clone(), Vec::new(), duration, 4);
        (base, auth)
    }

    fn local_without_cache(base: UserBase) -> LocalAuthenticator {
        LocalAuthenticator::new(Arc::new(RwLock::new(base)), Vec::new(), Duration::ZERO, 4)
    }

    // ---- SSH public keys fabricated by the test (format `authorized_keys`, `ssh-ed25519`)

    /// Two public curve points (test vectors 1 and 2 of RFC 8032, no secret).
    const POINT_A: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const POINT_B: &str = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";

    fn from_hex(h: &str) -> Vec<u8> {
        (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
            .collect()
    }

    fn base64(bytes: &[u8], filling: bool) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut s = String::new();
        for block in bytes.chunks(3) {
            let b = [
                block[0],
                block.get(1).copied().unwrap_or(0),
                block.get(2).copied().unwrap_or(0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            s.push(char::from(T[(n >> 18) as usize & 63]));
            s.push(char::from(T[(n >> 12) as usize & 63]));
            if block.len() > 1 {
                s.push(char::from(T[(n >> 6) as usize & 63]));
            } else if filling {
                s.push('=');
            }
            if block.len() > 2 {
                s.push(char::from(T[n as usize & 63]));
            } else if filling {
                s.push('=');
            }
        }
        s
    }

    /// The SSH blob of a `ssh-ed25519` key: string "ssh-ed25519" then a 32-byte string.
    fn blob_ed25519(point_hex: &str) -> Vec<u8> {
        let mut blob = Vec::new();
        blob.extend_from_slice(&11u32.to_be_bytes());
        blob.extend_from_slice(b"ssh-ed25519");
        blob.extend_from_slice(&32u32.to_be_bytes());
        blob.extend(from_hex(point_hex));
        blob
    }

    /// Line `authorized_keys` without comment.
    fn line_key(point_hex: &str) -> String {
        format!("ssh-ed25519 {}", base64(&blob_ed25519(point_hex), true))
    }

    /// Fingerprint `SHA256:...` as `ssh-keygen -l` (base64 without padding).
    fn fingerprint_key(point_hex: &str) -> String {
        let hash = Sha256::digest(blob_ed25519(point_hex));
        format!("SHA256:{}", base64(&hash, false))
    }

    fn is_existing(r: &Result<(), NorthError>, name: &str) -> bool {
        matches!(r, Err(NorthError::ExistingUser { name: n }) if n == name)
    }

    fn is_unknown(r: &Result<(), NorthError>, name: &str) -> bool {
        matches!(r, Err(NorthError::UnknownUser { name: n }) if n == name)
    }

    fn invalid_reason(r: &Result<(), NorthError>) -> Option<String> {
        match r {
            Err(NorthError::InvalidUserName { reason }) => Some(reason.clone()),
            _ => None,
        }
    }

    // ------------------------------------------------------------------ U-01 to U-04

    #[test]
    fn user_create_then_verify() {
        // exigence: NSO-OPS-AAA-03
        // exigence: BRIEF-SEC-1
        let _lock = lock_argon2();
        let good = password("bon");
        let mut base = UserBase::empty();
        base.create("alice", &good).unwrap();
        assert_eq!(base.list_entries(), vec!["alice".to_owned()]);
        assert!(verified(&base, "alice", &good), "valid password refused");
        assert!(
            !verified(&base, "alice", &password("faux")),
            "wrong password accepted"
        );
        assert!(
            !verified(&base, "alice", &format!("{good}x")),
            "prefix only : accepted"
        );
        assert!(
            !verified(&base, "alice", &good[..good.len() - 1]),
            "truncated password accepted"
        );
        // Unknown user: never accepted, even with a password that exists elsewhere.
        assert!(!verified(&base, "zoe", &good));
        assert!(!UserBase::verify_fingerprint(None, &good));
        // A hash is specific to its password: alice's hash does not validate the password
        // of another user.
        let mut two = base_with("alice", &good);
        let other = password("autre");
        two.create("bob", &other).unwrap();
        assert!(verified(&two, "bob", &other));
        assert!(!verified(&two, "bob", &good));
        assert!(!verified(&two, "alice", &other));
    }

    #[test]
    fn user_unknown_same_computation_argon2() {
        // exigence: BRIEF-SEC-1
        let _lock = lock_argon2();
        let good = password("bon");
        let base = base_with("alice", &good);
        let fingerprint = base.fingerprint("alice").unwrap();

        // Associated function: dummy hash (unknown name) or real hash, same cost.
        let n0 = verification_count_argon2();
        assert!(!UserBase::verify_fingerprint(None, "x"));
        let n1 = verification_count_argon2();
        assert_eq!(n1, n0 + 1, "unknown name : one argon2 computation");
        assert!(!UserBase::verify_fingerprint(
            Some(&fingerprint),
            &password("faux")
        ));
        let n2 = verification_count_argon2();
        assert_eq!(n2, n1 + 1, "wrong password : one argon2 computation");
        assert!(UserBase::verify_fingerprint(Some(&fingerprint), &good));
        assert_eq!(verification_count_argon2(), n2 + 1);

        // Through the authenticator: same accounts, same refusal (no hint about the account).
        let auth = local_without_cache(base);
        let prior = verification_count_argon2();
        let unknown = auth
            .verify_password("zoe", &password("faux"), LOCAL, Listener::Cli)
            .unwrap_err();
        let after_unknown = verification_count_argon2();
        assert_eq!(after_unknown, prior + 1, "unknown name : one computation");
        let bogus = auth
            .verify_password("alice", &password("faux"), LOCAL, Listener::Cli)
            .unwrap_err();
        assert_eq!(
            verification_count_argon2(),
            after_unknown + 1,
            "wrong password : one computation"
        );
        assert!(matches!(unknown, NorthError::Authentication { .. }));
        assert!(matches!(bogus, NorthError::Authentication { .. }));
        assert_eq!(
            unknown.to_string(),
            bogus.to_string(),
            "the refusal does not distinguish an unknown name from a wrong password"
        );
    }

    #[test]
    fn user_fingerprint_phc_argon2id_and_salt() {
        // exigence: BRIEF-SEC-5
        // exigence: BRIEF-TECH-13
        let _lock = lock_argon2();
        let good = password("bon");
        let a = base_with("alice", &good);
        let b = base_with("alice", &good);
        let ea = a.fingerprint("alice").unwrap();
        let eb = b.fingerprint("alice").unwrap();
        assert!(ea.starts_with("$argon2id$v=19$"), "format PHC : {ea}");
        assert_ne!(ea, eb, "two creations of the same password : same salt");
        // `$argon2id$v=19$m=…,t=…,p=…$<salt>$<hash>` with the fixed contract parameters.
        let fields: Vec<&str> = ea.split('$').collect();
        assert_eq!(fields.len(), 6, "PHC fields : {fields:?}");
        assert_eq!(
            fields[3],
            format!("m={ARGON2_MEMORY_KIO},t={ARGON2_ITERATIONS},p={ARGON2_PARALLELISM}")
        );
        assert_eq!(
            (ARGON2_MEMORY_KIO, ARGON2_ITERATIONS, ARGON2_PARALLELISM),
            (19_456, 2, 1)
        );
        // Salt of 16 bytes (22 base64 characters without padding), output of 32 bytes (43).
        assert_eq!(fields[4].len(), 22, "salt : {}", fields[4]);
        assert_eq!(fields[5].len(), 43, "hash : {}", fields[5]);
        // The salt also differs from one user to another in the same database.
        let mut two = base_with("alice", &good);
        two.create("bob", &good).unwrap();
        assert_ne!(two.fingerprint("alice"), two.fingerprint("bob"));
        // Nothing but the hash: neither the password nor an unknown name.
        assert!(!ea.contains(&good));
        assert!(two.fingerprint("zoe").is_none());
    }

    /// Shared buffer where the `tracing` log of a test is written.
    #[derive(Clone)]
    struct Buffer(Arc<Mutex<Vec<u8>>>);

    impl Write for Buffer {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            if let Ok(mut g) = self.0.lock() {
                g.extend_from_slice(data);
            }
            Ok(data.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn user_no_plain_secret() {
        // exigence: BRIEF-SEC-5
        let _lock = lock_argon2();
        let folder = Folder::new();
        let (m1, m2, bogus, too_long) = (
            password("un"),
            password("deux"),
            password("faux"),
            format!("{}{}", "y".repeat(PASSWORD_MAX), random_hex(6)),
        );
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let subscriber = {
            let t = buffer.clone();
            tracing_subscriber::fmt()
                .with_writer(move || Buffer(t.clone()))
                .with_max_level(tracing::Level::TRACE)
                .with_ansi(false)
                .finish()
        };
        let mut messages = String::new();
        tracing::subscriber::with_default(subscriber, || {
            let mut base = UserBase::open(&folder.base()).unwrap();
            base.create("alice", &m1).unwrap();
            // After a failure (duplicate, password refused, wrong password), never anything in clear text.
            for r in [
                base.create("alice", &m1),
                base.create("bob", &too_long),
                base.change_password("zoe", &bogus),
            ] {
                let e = r.unwrap_err();
                messages.push_str(&format!("{e} {e:?}\n"));
            }
            assert!(!verified(&base, "alice", &bogus));
            base.change_password("alice", &m2).unwrap();
            assert!(verified(&base, "alice", &m2));
            let auth = local_without_cache(base);
            let e = auth
                .verify_password("alice", &bogus, LOCAL, Listener::Cli)
                .unwrap_err();
            messages.push_str(&format!("{e} {e:?}\n"));
            let e = auth
                .verify_password("alice", &too_long, LOCAL, Listener::Cli)
                .unwrap_err();
            messages.push_str(&format!("{e} {e:?}\n{auth:?}\n"));
        });
        let trace = buffer.lock().map(|g| g.clone()).unwrap_or_default();
        let files = folder.all_content();
        assert!(!files.is_empty(), "the database should be written");
        for secret in [&m1, &m2, &bogus, &too_long] {
            assert!(!contains(&files, secret), "secret in a file");
            assert!(!contains(&trace, secret), "secret in a trace");
            assert!(!messages.contains(secret.as_str()), "secret in an error");
        }
    }

    // ------------------------------------------------------------------ U-05 to U-09

    #[test]
    fn user_name_duplicate() {
        // exigence: NSO-OPS-AAA-02
        let _lock = lock_argon2();
        let (m1, m2) = (password("un"), password("deux"));
        let mut base = base_with("alice", &m1);
        let r = base.create("alice", &m2);
        assert!(is_existing(&r, "alice"), "duplicate : {r:?}");
        // The duplicate changes nothing: the old password still works, the new one does not.
        assert!(verified(&base, "alice", &m1));
        assert!(!verified(&base, "alice", &m2));
        assert_eq!(base.list_entries(), vec!["alice".to_owned()]);
        // Uppercase: a different name (names are case-sensitive).
        base.create("Alice", &m2).unwrap();
        assert_eq!(
            base.list_entries(),
            vec!["Alice".to_owned(), "alice".to_owned()]
        );
    }

    #[test]
    fn user_name_invalid() {
        // exigence: NSO-OPS-AAA-02
        // exigence: RFC6242-3-MUST-1
        let _lock = lock_argon2();
        let m = password("mdp");
        let mut base = UserBase::empty();
        let case: Vec<(String, &str)> = vec![
            (String::new(), "empty"),
            ("a".repeat(65), "64"),
            ("-alice".to_owned(), "dash"),
            ("a b".to_owned(), "characters"),
            ("a/b".to_owned(), "characters"),
            ("a<b".to_owned(), "characters"),
            ("a&b".to_owned(), "characters"),
            ("é".to_owned(), "characters"),
            ("a\0b".to_owned(), "characters"),
            ("a\nb".to_owned(), "characters"),
        ];
        for (name, word) in &case {
            let r = base.create(name, &m);
            let reason = invalid_reason(&r);
            assert!(
                reason.as_deref().is_some_and(|x| x.contains(word)),
                "name {name:?} : expected NomUtilisateurInvalide citing « {word} », got {r:?}"
            );
            assert!(
                !reason.unwrap_or_default().contains(&m),
                "the password must not be echoed back"
            );
        }
        assert!(base.list_entries().is_empty(), "no invalid name is created");
        // Valid limits: 64 characters, the full allowed alphabet, `-` anywhere but at the start.
        for name in ["a".repeat(64), "Az09._-x".to_owned(), "_a".to_owned()] {
            base.create(&name, &m).unwrap();
        }
        assert_eq!(base.list_entries().len(), 3);
    }

    #[test]
    fn user_deletion() {
        // exigence: NSO-OPS-AAA-02
        let _lock = lock_argon2();
        let (m, point) = (password("mdp"), POINT_A);
        let mut base = base_with("alice", &m);
        let r = base.delete("zoe");
        assert!(is_unknown(&r, "zoe"), "absent : {r:?}");
        base.add_public_key("alice", &line_key(point)).unwrap();
        base.delete("alice").unwrap();
        assert!(base.list_entries().is_empty());
        assert!(base.fingerprint("alice").is_none());
        assert!(!verified(&base, "alice", &m), "deleted but still logs in");
        let r = base.delete("alice");
        assert!(is_unknown(&r, "alice"), "second deletion : {r:?}");
        // A key of the deleted user no longer works; recreated, the user starts with no key.
        assert!(!base.known_public_key("alice", &line_key(point)));
        assert!(matches!(
            base.public_keys("alice"),
            Err(NorthError::UnknownUser { .. })
        ));
        base.create("alice", &m).unwrap();
        assert_eq!(base.public_keys("alice").unwrap(), Vec::<String>::new());
        assert!(!base.known_public_key("alice", &line_key(point)));
        // Recreated, the user logs in with the new password.
        let auth = local_without_cache(base);
        assert!(
            auth.verify_password("alice", &m, LOCAL, Listener::Cli)
                .is_ok()
        );
    }

    #[test]
    fn user_password_change() {
        // exigence: NSO-OPS-AAA-03
        let _lock = lock_argon2();
        let (old, new) = (password("ancien"), password("nouveau"));
        let mut base = base_with("alice", &old);
        let prior = base.fingerprint("alice").unwrap();
        base.change_password("alice", &new).unwrap();
        assert!(!verified(&base, "alice", &old), "the old one still works");
        assert!(verified(&base, "alice", &new), "the new one is refused");
        assert_ne!(base.fingerprint("alice").unwrap(), prior);
        // Same password set again: new salt, hence new hash, and it still works.
        let middle = base.fingerprint("alice").unwrap();
        base.change_password("alice", &new).unwrap();
        assert_ne!(base.fingerprint("alice").unwrap(), middle, "salt reused");
        assert!(verified(&base, "alice", &new));
        // User absent, or password refused: nothing changes.
        let r = base.change_password("zoe", &new);
        assert!(is_unknown(&r, "zoe"), "absent : {r:?}");
        let r = base.change_password("alice", "");
        assert!(invalid_reason(&r).is_some(), "empty password : {r:?}");
        assert!(verified(&base, "alice", &new));
        assert_eq!(base.list_entries(), vec!["alice".to_owned()]);
    }

    #[test]
    fn user_password_empty_or_too_long() {
        // exigence: BRIEF-SEC-5
        let _lock = lock_argon2();
        let mut base = UserBase::empty();
        let r = base.create("alice", "");
        assert!(invalid_reason(&r).is_some(), "empty : {r:?}");
        let too_long = "z".repeat(PASSWORD_MAX + 1);
        let r = base.create("alice", &too_long);
        assert!(invalid_reason(&r).is_some(), "1 025 octets : {r:?}");
        assert!(
            !invalid_reason(&r).unwrap_or_default().contains(&too_long),
            "password echoed in the error"
        );
        assert!(base.list_entries().is_empty(), "nothing is created");
        // At most 1,024 bytes: accepted (limit counted in bytes, not characters).
        let limit = "z".repeat(PASSWORD_MAX);
        base.create("alice", &limit).unwrap();
        assert!(verified(&base, "alice", &limit));
        let accents = "é".repeat(PASSWORD_MAX / 2 + 1);
        assert!(accents.len() > PASSWORD_MAX && accents.chars().count() <= PASSWORD_MAX);
        let r = base.create("bob", &accents);
        assert!(invalid_reason(&r).is_some(), "bytes, not characters");
        // A password that is too long is refused BEFORE any hashing (no possible slowdown).
        let prior = verification_count_argon2();
        let fingerprint = base.fingerprint("alice").unwrap();
        assert!(!UserBase::verify_fingerprint(Some(&fingerprint), &too_long));
        assert!(!UserBase::verify_fingerprint(None, &too_long));
        assert_eq!(
            verification_count_argon2(),
            prior,
            "computation before refusal"
        );
        let auth = local_without_cache(base);
        let e = auth
            .verify_password("alice", &too_long, LOCAL, Listener::Cli)
            .unwrap_err();
        assert!(matches!(e, NorthError::Authentication { .. }), "{e:?}");
        assert_eq!(
            verification_count_argon2(),
            prior,
            "computation before refusal"
        );
        // Change to an empty or too-long password: refused too.
        let mut other = base_with("alice", &limit);
        let r = other.change_password("alice", &too_long);
        assert!(invalid_reason(&r).is_some(), "{r:?}");
        assert!(verified(&other, "alice", &limit));
    }

    // ------------------------------------------------------------------ U-10, U-11

    #[test]
    fn user_authenticator_identity() {
        // exigence: RFC6241-2.2-MUST-3
        // exigence: RFC8040-2.5-MUST-4
        let _lock = lock_argon2();
        let good = password("bon");
        let auth = local_without_cache(base_with("alice", &good));
        let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
        for listener in [
            Listener::Restconf,
            Listener::Netconf,
            Listener::JsonRpc,
            Listener::Cli,
        ] {
            let identity = auth
                .verify_password("alice", &good, address, listener)
                .unwrap();
            assert_eq!(identity.name, "alice");
            assert_eq!(identity.method, Method::Password);
            assert_eq!(identity.address, address);
            assert_eq!(identity.listener, listener);
            assert_eq!(
                identity.session, None,
                "the session comes from the registry"
            );
            let display = format!("{identity:?}");
            assert!(!display.contains(&good), "password in the Debug");
        }
        for (name, word) in [
            ("alice", password("faux")),
            ("zoe", good.clone()),
            ("", good.clone()),
        ] {
            let r = auth.verify_password(name, &word, address, Listener::Restconf);
            assert!(
                matches!(r, Err(NorthError::Authentication { .. })),
                "name {name:?} : {r:?}"
            );
        }
        // Empty password: refused (never an identity).
        assert!(
            auth.verify_password("alice", "", address, Listener::Cli)
                .is_err()
        );
        // A known name that cannot be represented in XML is not accepted either.
        assert!(
            auth.verify_password("a<b", &good, address, Listener::Netconf)
                .is_err()
        );
    }

    #[test]
    fn user_ssh_public_key() {
        // exigence: NSO-OPS-AAA-14
        let _lock = lock_argon2();
        let m = password("mdp");
        let mut base = base_with("alice", &m);
        base.create("bob", &password("bob")).unwrap();
        let (cle_a, cle_b) = (line_key(POINT_A), line_key(POINT_B));
        base.add_public_key("alice", &cle_a).unwrap();
        assert_eq!(
            base.public_keys("alice").unwrap(),
            vec![fingerprint_key(POINT_A)],
            "SHA-256 fingerprint in the format of `ssh-keygen -l`"
        );
        assert!(base.known_public_key("alice", &cle_a));
        assert!(!base.known_public_key("alice", &cle_b));
        assert!(!base.known_public_key("bob", &cle_a), "alice's key");
        assert!(!base.known_public_key("zoe", &cle_a));

        let auth = local_without_cache(base);
        let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));
        let identity = auth
            .verify_public_key("alice", &cle_a, address, Listener::Netconf)
            .unwrap();
        assert_eq!(identity.name, "alice");
        assert_eq!(identity.method, Method::PublicKey);
        assert_eq!(identity.address, address);
        assert_eq!(identity.listener, Listener::Netconf);
        for (name, key) in [
            ("alice", cle_b.as_str()),
            ("bob", cle_a.as_str()),
            ("zoe", cle_a.as_str()),
            ("alice", "ssh-ed25519"),
            ("alice", ""),
        ] {
            let r = auth.verify_public_key(name, key, address, Listener::Cli);
            assert!(
                matches!(r, Err(NorthError::Authentication { .. })),
                "{name} / {key:?} : {r:?}"
            );
        }
    }

    #[test]
    fn user_keys_add_remove_list() {
        // exigence: NSO-OPS-AAA-14
        let _lock = lock_argon2();
        let mut base = base_with("alice", &password("mdp"));
        let (cle_a, cle_b) = (line_key(POINT_A), line_key(POINT_B));
        let r = base.add_public_key("zoe", &cle_a);
        assert!(is_unknown(&r, "zoe"), "{r:?}");
        for mal_ecrite in [
            "",
            "not a key",
            "ssh-ed25519",
            "ssh-ed25519 !!!!",
            "ssh-ed25519 AAAA",
        ] {
            let r = base.add_public_key("alice", mal_ecrite);
            assert!(
                matches!(r, Err(NorthError::Usage { .. })),
                "{mal_ecrite:?} : {r:?}"
            );
        }
        assert_eq!(base.public_keys("alice").unwrap().len(), 0);
        // Two keys: the list is sorted by fingerprint.
        base.add_public_key("alice", &cle_b).unwrap();
        base.add_public_key("alice", &cle_a).unwrap();
        let mut expected = vec![fingerprint_key(POINT_A), fingerprint_key(POINT_B)];
        expected.sort();
        assert_eq!(base.public_keys("alice").unwrap(), expected);
        // Removal by fingerprint: only that key disappears.
        base.delete_public_key("alice", &fingerprint_key(POINT_A))
            .unwrap();
        assert!(!base.known_public_key("alice", &cle_a));
        assert!(base.known_public_key("alice", &cle_b));
        assert_eq!(
            base.public_keys("alice").unwrap(),
            vec![fingerprint_key(POINT_B)]
        );
        let r = base.delete_public_key("alice", &fingerprint_key(POINT_A));
        assert!(
            matches!(r, Err(NorthError::Usage { .. })),
            "already removed"
        );
        let r = base.delete_public_key("zoe", &fingerprint_key(POINT_B));
        assert!(is_unknown(&r, "zoe"), "{r:?}");
    }

    // ------------------------------------------------------------------ U-12, file

    #[test]
    fn user_persistence_after_reopening() {
        // exigence: NSO-OPS-AAA-02
        let _lock = lock_argon2();
        let folder = Folder::new();
        let (m1, m2) = (password("un"), password("deux"));
        let (empreinte_alice, empreinte_bob);
        {
            let mut base = UserBase::open(&folder.base()).unwrap();
            assert!(base.list_entries().is_empty(), "missing file : empty base");
            base.create("alice", &m1).unwrap();
            base.create("bob", &m2).unwrap();
            base.add_public_key("alice", &line_key(POINT_A)).unwrap();
            base.add_public_key("alice", &line_key(POINT_B)).unwrap();
            empreinte_alice = base.fingerprint("alice").unwrap();
            empreinte_bob = base.fingerprint("bob").unwrap();
        }
        let base = UserBase::open(&folder.base()).unwrap();
        assert_eq!(
            base.list_entries(),
            vec!["alice".to_owned(), "bob".to_owned()]
        );
        assert_eq!(base.fingerprint("alice").unwrap(), empreinte_alice);
        assert_eq!(base.fingerprint("bob").unwrap(), empreinte_bob);
        assert!(verified(&base, "alice", &m1));
        assert!(verified(&base, "bob", &m2));
        assert!(!verified(&base, "alice", &m2));
        let mut expected = vec![fingerprint_key(POINT_A), fingerprint_key(POINT_B)];
        expected.sort();
        assert_eq!(base.public_keys("alice").unwrap(), expected);
        assert!(base.known_public_key("alice", &line_key(POINT_A)));
        assert!(base.public_keys("bob").unwrap().is_empty());
        // A change and a deletion are also durable.
        let mut base = base;
        base.delete("bob").unwrap();
        base.change_password("alice", &m2).unwrap();
        let after = UserBase::open(&folder.base()).unwrap();
        assert_eq!(after.list_entries(), vec!["alice".to_owned()]);
        assert!(verified(&after, "alice", &m2));
        assert!(!verified(&after, "alice", &m1));
        // File permissions: only the owner can read it (`0600`).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(folder.base())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "file permissions : {mode:o}");
        }
    }

    #[test]
    fn user_reload_if_modified() {
        // exigence: NSO-OPS-AAA-02
        let _lock = lock_argon2();
        let folder = Folder::new();
        let m = password("mdp");
        let mut reader = UserBase::open(&folder.base()).unwrap();
        let mut writer = UserBase::open(&folder.base()).unwrap();
        assert!(!reader.reload_if_modified().unwrap(), "nothing changed");
        writer.create("alice", &m).unwrap();
        // Another process wrote: the reader sees it on reload, only once.
        assert!(reader.reload_if_modified().unwrap());
        assert_eq!(reader.list_entries(), vec!["alice".to_owned()]);
        assert!(verified(&reader, "alice", &m));
        assert!(!reader.reload_if_modified().unwrap(), "already up to date");
        // Password changed elsewhere: the old one stops working after reload.
        let new = password("nouveau");
        writer.change_password("alice", &new).unwrap();
        assert!(reader.reload_if_modified().unwrap());
        assert!(!verified(&reader, "alice", &m));
        assert!(verified(&reader, "alice", &new));
        // In-memory database (no file): never reloaded.
        assert!(!UserBase::empty().reload_if_modified().unwrap());
    }

    #[test]
    fn user_two_writers_lose_nothing() {
        // exigence: NSO-OPS-AAA-02
        let _lock = lock_argon2();
        let folder = Folder::new();
        let (m1, m2) = (password("un"), password("deux"));
        // Two "processes" open the database, then each writes without having reloaded: the write
        // re-reads the file under the lock, so no change is lost.
        let mut first = UserBase::open(&folder.base()).unwrap();
        let mut second = UserBase::open(&folder.base()).unwrap();
        first.create("alice", &m1).unwrap();
        second.create("bob", &m2).unwrap();
        let reread = UserBase::open(&folder.base()).unwrap();
        assert_eq!(
            reread.list_entries(),
            vec!["alice".to_owned(), "bob".to_owned()]
        );
        assert!(verified(&reread, "alice", &m1));
        assert!(verified(&reread, "bob", &m2));
        // A duplicate created by the other "process" is seen under the lock.
        let r = first.create("bob", &m1);
        assert!(is_existing(&r, "bob"), "duplicate across processes : {r:?}");
    }

    #[test]
    fn user_file_corrupted_without_content() {
        // exigence: BRIEF-SEC-5
        let _lock = lock_argon2();
        let folder = Folder::new();
        let marker = format!("MARQUEUR-{}", random_hex(10));
        std::fs::write(
            folder.base(),
            format!("{marker}\n\u{0}\u{1}not a database\n"),
        )
        .unwrap();
        let r = UserBase::open(&folder.base());
        let Err(e) = r else {
            panic!("a corrupted file must be refused");
        };
        assert!(matches!(e, NorthError::Io { .. }), "{e:?}");
        assert!(
            !format!("{e} {e:?}").contains(&marker),
            "content echoed back"
        );
        // A directory in place of the file: Io too.
        let path: &Path = &folder.path;
        assert!(UserBase::open(path).is_err());
    }

    // ------------------------------------------------------------------ U-13

    #[test]
    fn user_debug_masked() {
        // exigence: BRIEF-SEC-5
        let _lock = lock_argon2();
        let m = password("mdp");
        let mut base = base_with("alice", &m);
        base.add_public_key("alice", &line_key(POINT_A)).unwrap();
        let fingerprint = base.fingerprint("alice").unwrap();
        let salt = fingerprint.split('$').nth(4).unwrap().to_owned();
        let display = format!("{base:?} {base:#?}");
        for forbidden in [
            m.as_str(),
            fingerprint.as_str(),
            salt.as_str(),
            "$argon2",
            "SHA256:",
            "ssh-ed25519",
        ] {
            assert!(
                !display.contains(forbidden),
                "Debug of the base contains {forbidden}"
            );
        }
        let auth = LocalAuthenticator::new(
            Arc::new(RwLock::new(base)),
            Vec::new(),
            Duration::from_secs(60),
            4,
        );
        assert!(
            auth.verify_password("alice", &m, LOCAL, Listener::Cli)
                .is_ok()
        );
        let display = format!("{auth:?} {auth:#?}");
        for forbidden in [m.as_str(), fingerprint.as_str(), "$argon2", "alice"] {
            assert!(
                !display.contains(forbidden),
                "Debug of the authenticator contains {forbidden}"
            );
        }
    }

    // ------------------------------------------------------------------ U-14

    proptest! {
        #![proptest_config(ProptestConfig { cases: 32, failure_persistence: None, ..ProptestConfig::default() })]

        #[test]
        fn prop_utilisateur_verifie_seulement_le_bon_mot_de_passe(
            m in "[ -~]{1,40}",
            other in "[ -~]{1,40}",
        ) {
            // exigence: BRIEF-TEST-2
            let _lock = lock_argon2();
            prop_assume!(m != other);
            let base = base_with("alice", &m);
            prop_assert!(verified(&base, "alice", &m), "the valid password is refused");
            prop_assert!(!verified(&base, "alice", &other), "another password is accepted");
        }
    }

    // ------------------------------------------------------------------ U-T22, U-T23 (identity cache)

    // exigence: RFC8040-2.5-MUST-1
    #[test]
    fn auth_cache_identity_invalidation() {
        let _lock = lock_argon2();
        let pw1 = format!("mdp1-{}", random_hex(8));
        let pw2 = format!("mdp2-{}", random_hex(8));
        let verify = |a: &LocalAuthenticator, password: &str| {
            a.verify_password("alice", password, LOCAL, Listener::Cli)
        };

        // A verified password is memorized: the second check does not recompute `argon2`.
        let (base, auth) = local_with_cache(&pw1, Duration::from_secs(60));
        let n0 = verification_count_argon2();
        let identity = verify(&auth, &pw1).unwrap();
        assert_eq!(identity.name, "alice");
        let n1 = verification_count_argon2();
        assert!(n1 > n0, "the first verification computes argon2");
        assert!(verify(&auth, &pw1).is_ok());
        assert_eq!(
            verification_count_argon2(),
            n1,
            "cache : no new computation"
        );
        // A wrong password is never served by the cache.
        assert!(verify(&auth, &format!("{pw1}x")).is_err());
        assert!(verification_count_argon2() > n1);

        // Password change: the old one is refused immediately, the new one accepted.
        base.write()
            .unwrap()
            .change_password("alice", &pw2)
            .unwrap();
        assert!(verify(&auth, &pw1).is_err(), "old password still accepted");
        assert!(verify(&auth, &pw2).is_ok());
        assert!(verify(&auth, &pw2).is_ok());

        // User deletion: immediate refusal, even with a cache entry.
        base.write().unwrap().delete("alice").unwrap();
        assert!(verify(&auth, &pw2).is_err(), "deleted user still accepted");

        // After the deadline, `argon2` is redone.
        let (_base, short) = local_with_cache(&pw1, Duration::from_secs(1));
        assert!(verify(&short, &pw1).is_ok());
        std::thread::sleep(Duration::from_millis(1_600));
        let prior = verification_count_argon2();
        assert!(verify(&short, &pw1).is_ok());
        assert!(
            verification_count_argon2() > prior,
            "after expiry, argon2 must be redone"
        );

        // `cache_duration` = 0: never cache.
        let (_base, sans_cache) = local_with_cache(&pw1, Duration::ZERO);
        assert!(verify(&sans_cache, &pw1).is_ok());
        let prior = verification_count_argon2();
        assert!(verify(&sans_cache, &pw1).is_ok());
        assert!(verify(&sans_cache, &pw1).is_ok());
        assert_eq!(verification_count_argon2(), prior + 2);
    }

    // exigence: BRIEF-SEC-5
    #[test]
    fn auth_cache_without_plain_secret() {
        let _lock = lock_argon2();
        let pw = format!("mdp-{}", random_hex(8));
        let (base, auth) = local_with_cache(&pw, Duration::from_secs(60));
        assert!(
            auth.verify_password("alice", &pw, LOCAL, Listener::Cli)
                .is_ok()
        );

        // The `Debug` of the authenticator (full cache) shows neither the password nor the hash.
        let fingerprint = base.read().unwrap().fingerprint("alice").unwrap();
        let display = format!("{auth:?}");
        assert!(!display.contains(&pw), "password in the Debug");
        assert!(
            !display.contains(&fingerprint),
            "argon2 fingerprint in the Debug"
        );
        assert!(!display.contains("$argon2"));
        let displayed_base = format!("{:?}", base.read().unwrap());
        assert!(!displayed_base.contains(&fingerprint) && !displayed_base.contains(&pw));

        // The cache key depends on the name AND the password: the entry of `alice` serves neither
        // another password, nor another user, nor a password that differs only
        // by its end (concatenation collision).
        let prior = verification_count_argon2();
        assert!(
            auth.verify_password("alice", &format!("{pw}\0"), LOCAL, Listener::Cli)
                .is_err()
        );
        assert!(
            auth.verify_password("alice", &pw[..pw.len() - 1], LOCAL, Listener::Cli)
                .is_err()
        );
        assert!(
            auth.verify_password("bob", &pw, LOCAL, Listener::Cli)
                .is_err()
        );
        assert!(
            verification_count_argon2() >= prior + 3,
            "each attempt not in the cache computes argon2"
        );
        // The correct password is still served by the cache (no new computation).
        let after = verification_count_argon2();
        assert!(
            auth.verify_password("alice", &pw, LOCAL, Listener::Cli)
                .is_ok()
        );
        assert_eq!(verification_count_argon2(), after);
    }
}
