//! Access-list decision logic, shared by the data plane and unit tests.

use crate::auth::{verify_dummy_password, verify_password};
use crate::model::AccessList;
use crate::validate::{ip_matches, normalize_mapped};
use std::net::IpAddr;

/// IP leg of the decision: true when the client list does not block `ip`.
/// - any matching "deny" rule blocks (deny wins, regardless of order),
/// - if "allow" rules exist, one must match,
/// - no client rules at all means the IP leg passes.
/// Every rule is evaluated: an early matching "allow" must not shadow a
/// later "deny". An IPv4-mapped IPv6 client (`::ffff:10.1.2.3`) is
/// unwrapped first so it matches IPv4 rules.
pub fn ip_allowed(list: &AccessList, ip: IpAddr) -> bool {
    let ip = normalize_mapped(ip);
    let mut has_allow = false;
    let mut allowed = false;
    let mut denied = false;
    for c in &list.clients {
        match c.directive.as_str() {
            "deny" => {
                if ip_matches(&c.address, ip) {
                    denied = true;
                }
            }
            "allow" => {
                has_allow = true;
                if ip_matches(&c.address, ip) {
                    allowed = true;
                }
            }
            _ => {}
        }
    }
    if denied {
        return false;
    }
    allowed || !has_allow
}

/// Auth leg: true when there are no auth items, or the supplied
/// username/password matches one item (stored passwords are bcrypt hashes).
pub fn auth_allowed(list: &AccessList, credentials: Option<(&str, &str)>) -> bool {
    if list.auth_items.is_empty() {
        return true;
    }
    match credentials {
        Some((user, pass)) => {
            // Unknown username must cost the same bcrypt verify as a
            // wrong password, or timing enumerates valid usernames.
            let mut matched_user = false;
            let mut ok = false;
            for item in &list.auth_items {
                if item.username == user {
                    matched_user = true;
                    ok |= verify_password(pass, &item.password);
                }
            }
            if !matched_user {
                verify_dummy_password(pass);
            }
            ok
        }
        None => false,
    }
}

/// Full decision over the *configured* legs only: an access list with no
/// client rules has no IP leg, one with no auth items has no auth leg, and
/// a list with neither allows everyone. With satisfy_any, one passing leg
/// is enough; otherwise every configured leg must pass.
pub fn decide(list: &AccessList, ip: IpAddr, credentials: Option<(&str, &str)>) -> bool {
    let mut legs: Vec<bool> = Vec::new();
    if !list.clients.is_empty() {
        legs.push(ip_allowed(list, ip));
    }
    if !list.auth_items.is_empty() {
        legs.push(auth_allowed(list, credentials));
    }
    if legs.is_empty() {
        return true;
    }
    if list.satisfy_any {
        legs.iter().any(|v| *v)
    } else {
        legs.iter().all(|v| *v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::hash_password;
    use crate::model::{AccessAuthItem, AccessClient};

    fn list(clients: Vec<(&str, &str)>, satisfy_any: bool, with_auth: bool) -> AccessList {
        AccessList {
            id: 1,
            name: "t".into(),
            satisfy_any,
            pass_auth: false,
            clients: clients
                .into_iter()
                .map(|(a, d)| AccessClient {
                    address: a.into(),
                    directive: d.into(),
                })
                .collect(),
            auth_items: if with_auth {
                vec![AccessAuthItem {
                    username: "u".into(),
                    password: hash_password("p@ssword-9").unwrap(),
                }]
            } else {
                vec![]
            },
            created_at: 0,
            updated_at: 0,
        }
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn allow_and_deny() {
        let l = list(vec![("10.0.0.0/8", "allow")], false, false);
        assert!(decide(&l, ip("10.1.2.3"), None));
        assert!(!decide(&l, ip("8.8.8.8"), None));

        let l = list(vec![("10.9.0.0/16", "deny"), ("all", "allow")], false, false);
        assert!(!decide(&l, ip("10.9.1.1"), None));
        assert!(decide(&l, ip("1.2.3.4"), None));

        let l = list(vec![], false, false);
        assert!(decide(&l, ip("8.8.8.8"), None));
    }

    #[test]
    fn deny_wins_regardless_of_order() {
        // The audit case: allow listed before the deny it must not shadow.
        let l = list(
            vec![("10.0.0.0/8", "allow"), ("10.9.0.0/16", "deny")],
            false,
            false,
        );
        assert!(!decide(&l, ip("10.9.1.1"), None));
        assert!(decide(&l, ip("10.8.1.1"), None));
        assert!(!decide(&l, ip("8.8.8.8"), None));

        // Same rules, deny first: identical outcome.
        let l = list(
            vec![("10.9.0.0/16", "deny"), ("10.0.0.0/8", "allow")],
            false,
            false,
        );
        assert!(!decide(&l, ip("10.9.1.1"), None));
        assert!(decide(&l, ip("10.8.1.1"), None));

        // A broad allow cannot override a specific deny in either order.
        for clients in [
            vec![("all", "allow"), ("10.9.1.1", "deny")],
            vec![("10.9.1.1", "deny"), ("all", "allow")],
        ] {
            let l = list(clients, false, false);
            assert!(!decide(&l, ip("10.9.1.1"), None));
            assert!(decide(&l, ip("10.9.1.2"), None));
        }

        // Deny-only list: matching client blocked, others pass.
        let l = list(vec![("10.0.0.0/8", "deny")], false, false);
        assert!(!decide(&l, ip("10.1.2.3"), None));
        assert!(decide(&l, ip("8.8.8.8"), None));
    }

    #[test]
    fn mapped_ipv6_client_matches_ipv4_rules() {
        // Allow side: mapped client satisfies an IPv4 allow rule.
        let l = list(vec![("10.0.0.0/8", "allow")], false, false);
        assert!(decide(&l, ip("::ffff:10.1.2.3"), None));
        assert!(decide(&l, ip("::ffff:a01:203"), None));
        assert!(!decide(&l, ip("::ffff:8.8.8.8"), None));

        // Deny side: mapped client is caught by an IPv4 deny rule, even
        // when a broad allow precedes it.
        let l = list(
            vec![("all", "allow"), ("10.9.0.0/16", "deny")],
            false,
            false,
        );
        assert!(!decide(&l, ip("::ffff:10.9.1.1"), None));
        assert!(decide(&l, ip("::ffff:10.8.1.1"), None));
    }

    #[test]
    fn basic_auth_leg() {
        let l = list(vec![], false, true);
        assert!(!decide(&l, ip("1.2.3.4"), None));
        assert!(!decide(&l, ip("1.2.3.4"), Some(("u", "wrong"))));
        assert!(decide(&l, ip("1.2.3.4"), Some(("u", "p@ssword-9"))));
        // Unknown user: dummy verify path, still denied.
        assert!(!decide(&l, ip("1.2.3.4"), Some(("nosuch", "p@ssword-9"))));
    }

    #[test]
    fn satisfy_any_vs_all() {
        // IP fails, auth passes.
        let any = list(vec![("10.0.0.0/8", "allow")], true, true);
        assert!(decide(&any, ip("8.8.8.8"), Some(("u", "p@ssword-9"))));
        let all = list(vec![("10.0.0.0/8", "allow")], false, true);
        assert!(!decide(&all, ip("8.8.8.8"), Some(("u", "p@ssword-9"))));
        assert!(decide(&all, ip("10.0.0.9"), Some(("u", "p@ssword-9"))));
    }
}
