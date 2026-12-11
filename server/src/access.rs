//! Access-list decision logic, shared by the data plane and unit tests.

use crate::auth::verify_password;
use crate::model::AccessList;
use crate::validate::ip_matches;
use std::net::IpAddr;

/// IP leg of the decision: true when the client list does not block `ip`.
/// - any matching "deny" rule blocks (deny wins),
/// - if "allow" rules exist, one must match,
/// - no client rules at all means the IP leg passes.
pub fn ip_allowed(list: &AccessList, ip: IpAddr) -> bool {
    let mut has_allow = false;
    for c in &list.clients {
        match c.directive.as_str() {
            "deny" => {
                if ip_matches(&c.address, ip) {
                    return false;
                }
            }
            "allow" => {
                has_allow = true;
                if ip_matches(&c.address, ip) {
                    return true;
                }
            }
            _ => {}
        }
    }
    !has_allow
}

/// Auth leg: true when there are no auth items, or the supplied
/// username/password matches one item (stored passwords are bcrypt hashes).
pub fn auth_allowed(list: &AccessList, credentials: Option<(&str, &str)>) -> bool {
    if list.auth_items.is_empty() {
        return true;
    }
    match credentials {
        Some((user, pass)) => list
            .auth_items
            .iter()
            .any(|i| i.username == user && verify_password(pass, &i.password)),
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
    fn basic_auth_leg() {
        let l = list(vec![], false, true);
        assert!(!decide(&l, ip("1.2.3.4"), None));
        assert!(!decide(&l, ip("1.2.3.4"), Some(("u", "wrong"))));
        assert!(decide(&l, ip("1.2.3.4"), Some(("u", "p@ssword-9"))));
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
