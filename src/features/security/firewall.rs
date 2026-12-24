//! Whether a firewall filters what comes in, read from what `nft` and
//! `iptables-save` print. The hardening check behind it is in [`super::root`].

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::BTreeMap;

/// What a rule does to every packet that reaches it.
enum Always {
    Drop,
    Accept,
    Return,
    Jump(String),
    Goto(String),
}

/// Each chain's rules that apply to every packet, in order. A rule with a
/// match is left out: whether it applies depends on the packet.
type Chains = BTreeMap<String, Vec<Always>>;

/// More hops than any firewall takes; the kernel refuses a loop itself.
const MAX_CHAIN_DEPTH: usize = 16;

/// Whether `chain` refuses what none of its rules let in: `Some(true)` when
/// it ends in a drop or reject, `Some(false)` when it accepts, `None` when it
/// hands the packet back. Proxmox VE keeps its default policy in a chain
/// `INPUT` only jumps to.
///
/// Only a drop of *everything* counts beyond the input chain itself. With its
/// host rules off or its policy on accept, Proxmox still leaves chains behind
/// that drop broadcast noise, and fail2ban's chains drop only who it banned.
fn refuses_the_rest(chains: &Chains, chain: &str, depth: usize) -> Option<bool> {
    if depth == MAX_CHAIN_DEPTH {
        return None;
    }
    for rule in chains.get(chain)? {
        match rule {
            Always::Drop => return Some(true),
            Always::Accept => return Some(false),
            Always::Return => return None,
            Always::Goto(target) => return refuses_the_rest(chains, target, depth + 1),
            Always::Jump(target) => {
                let verdict = refuses_the_rest(chains, target, depth + 1);
                if verdict.is_some() {
                    return verdict;
                }
            }
        }
    }
    None
}

/// An `nft list ruleset` rule that applies to every packet. The counter
/// `iptables-nft` puts in each rule is not a match.
fn nft_always(rule: &str) -> Option<Always> {
    let mut words = rule.split_whitespace().peekable();
    if words.next_if_eq(&"counter").is_some() && words.next_if_eq(&"packets").is_some() {
        // `packets N bytes N`
        words.nth(2)?;
    }
    match words.next()? {
        "drop" | "reject" => Some(Always::Drop),
        "accept" => Some(Always::Accept),
        "return" => Some(Always::Return),
        "jump" => words.next().map(|c| Always::Jump(c.to_string())),
        "goto" => words.next().map(|c| Always::Goto(c.to_string())),
        _ => None,
    }
}

/// Whether `nft list ruleset` filters what comes in: an input hook whose
/// chain drops by policy, has a rule that drops or rejects, or hands over to
/// a chain that refuses the rest.
pub fn nft_filters_input(ruleset: &str) -> bool {
    // A jump stays within its table, and tables share chain names.
    ruleset.split("\ntable ").any(nft_table_filters_input)
}

fn nft_table_filters_input(table: &str) -> bool {
    let mut chains = Chains::new();
    let mut inputs = Vec::new();
    let mut chain = "";
    let mut in_input = false;
    for line in table.lines().map(str::trim) {
        if let Some(name) = line.strip_prefix("chain ") {
            chain = name.trim_end_matches('{').trim_end();
            in_input = false;
        } else if line.contains("hook input") {
            in_input = true;
            inputs.push(chain);
            if line.contains("policy drop") {
                return true;
            }
        } else if in_input
            && (line.contains(" drop")
                || line.starts_with("drop")
                || line.contains(" reject")
                || line.starts_with("reject"))
        {
            return true;
        } else if let Some(rule) = nft_always(line) {
            chains.entry(chain.to_string()).or_default().push(rule);
        }
    }
    inputs
        .iter()
        .any(|input| refuses_the_rest(&chains, input, 0) == Some(true))
}

/// An `iptables-save` rule that applies to every packet, with its chain.
fn iptables_always(line: &str) -> Option<(&str, Always)> {
    let mut words = line.strip_prefix("-A ")?.split_whitespace();
    let chain = words.next()?;
    let rule = match (words.next()?, words.next()?) {
        ("-j", "DROP" | "REJECT") => Always::Drop,
        ("-j", "ACCEPT") => Always::Accept,
        ("-j", "RETURN") => Always::Return,
        ("-j", target) => Always::Jump(target.to_string()),
        ("-g", target) => Always::Goto(target.to_string()),
        _ => return None,
    };
    Some((chain, rule))
}

/// The same from `iptables-save -t filter`: INPUT dropping by policy, a rule
/// in it that drops, rejects or hands over to ufw, or a chain it hands over
/// to that refuses the rest.
pub fn iptables_filters_input(save: &str) -> bool {
    let mut chains = Chains::new();
    for (chain, rule) in save.lines().filter_map(iptables_always) {
        chains.entry(chain.to_string()).or_default().push(rule);
    }
    save.lines().any(|line| {
        line.starts_with(":INPUT DROP")
            || (line.starts_with("-A INPUT")
                && (line.contains("-j DROP")
                    || line.contains("-j REJECT")
                    || line.contains("-j ufw-")))
    }) || refuses_the_rest(&chains, "INPUT", 0) == Some(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firewalls_that_filter_input() {
        let nft = "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy accept;\n\t\ttcp dport 22 accept\n\t\tct state invalid drop\n\t}\n\tchain output {\n\t}\n}\n";
        assert!(nft_filters_input(nft));
        let docker_only = "table ip nat {\n\tchain POSTROUTING {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n\t}\n}\ntable ip filter {\n\tchain FORWARD {\n\t\ttype filter hook forward priority filter; policy drop;\n\t}\n}\n";
        assert!(!nft_filters_input(docker_only));
        assert!(nft_filters_input(
            "table inet f {\n chain i {\n  type filter hook input priority 0; policy drop;\n }\n}"
        ));
        assert!(iptables_filters_input(
            "*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -j ufw-before-input\nCOMMIT\n"
        ));
        assert!(iptables_filters_input(
            "*filter\n:INPUT DROP [0:0]\nCOMMIT\n"
        ));
        assert!(!iptables_filters_input(
            "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\n-A FORWARD -j DOCKER\nCOMMIT\n"
        ));
    }

    /// `iptables-save -t filter` on a Proxmox VE host (pve-firewall), cut to
    /// what matters here: `host` is what follows in `PVEFW-INPUT` and in
    /// `PVEFW-HOST-IN`, which exist only while the host's own firewall is on.
    fn pve_iptables(host: &str) -> String {
        format!(
            "*filter\n\
             :INPUT ACCEPT [0:0]\n\
             :FORWARD ACCEPT [0:0]\n\
             :PVEFW-INPUT - [0:0]\n\
             -A INPUT -j PVEFW-INPUT\n\
             -A FORWARD -j PVEFW-FORWARD\n\
             -A PVEFW-Drop -j PVEFW-DropBroadcast\n\
             -A PVEFW-Drop -p udp -m udp --dport 1900 -j DROP\n\
             -A PVEFW-DropBroadcast -m addrtype --dst-type BROADCAST -j DROP\n\
             -A PVEFW-FORWARD -m conntrack --ctstate INVALID -j DROP\n\
             -A PVEFW-reject -p tcp -j REJECT --reject-with tcp-reset\n\
             -A PVEFW-reject -j REJECT --reject-with icmp-host-prohibited\n\
             -A PVEFW-smurflog -j DROP\n\
             -A PVEFW-smurfs -s 224.0.0.0/4 -g PVEFW-smurflog\n\
             -A PVEFW-INPUT -m comment --comment \"PVESIG:x\"\n\
             {host}COMMIT\n"
        )
    }

    /// The host's own firewall on, ending in `policy`.
    fn pve_iptables_host_on(policy: &str) -> String {
        pve_iptables(&format!(
            "-A PVEFW-HOST-IN -i lo -j ACCEPT\n\
             -A PVEFW-HOST-IN -m conntrack --ctstate INVALID -j DROP\n\
             -A PVEFW-HOST-IN -m conntrack --ctstate INVALID,NEW -j PVEFW-smurfs\n\
             -A PVEFW-HOST-IN -p tcp -m tcp --dport 8006 -j RETURN\n\
             {policy}\
             -A PVEFW-INPUT -j PVEFW-HOST-IN\n"
        ))
    }

    #[test]
    fn proxmox_iptables_firewall_on() {
        assert!(iptables_filters_input(&pve_iptables_host_on(
            "-A PVEFW-HOST-IN -j PVEFW-Drop\n-A PVEFW-HOST-IN -j DROP\n"
        )));
        assert!(iptables_filters_input(&pve_iptables_host_on(
            "-A PVEFW-HOST-IN -g PVEFW-reject\n"
        )));
    }

    #[test]
    fn proxmox_iptables_firewall_off() {
        // Off for the datacenter: no PVEFW chain at all.
        assert!(!iptables_filters_input(
            "*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n"
        ));
        // Off for this host, on for its guests.
        assert!(!iptables_filters_input(&pve_iptables("")));
        // On, letting everything in: only broken packets are dropped.
        assert!(!iptables_filters_input(&pve_iptables_host_on(
            "-A PVEFW-HOST-IN -j RETURN\n"
        )));
    }

    /// `nft list ruleset` where pve-firewall wrote through `iptables-nft`.
    #[test]
    fn proxmox_iptables_nft() {
        let ruleset = |host: &str| {
            format!(
                "table ip filter {{\n\
                 \tchain PVEFW-INPUT {{\n\t\t counter packets 0 bytes 0\n{host}\t}}\n\n\
                 \tchain PVEFW-HOST-IN {{\n\
                 \t\tct state invalid counter packets 0 bytes 0 drop\n\
                 \t\ttcp dport 8006 counter packets 2 bytes 120 return\n\
                 \t\tcounter packets 9 bytes 540 drop\n\t}}\n\n\
                 \tchain INPUT {{\n\
                 \t\ttype filter hook input priority filter; policy accept;\n\
                 \t\tcounter packets 11 bytes 660 jump PVEFW-INPUT\n\t}}\n}}\n"
            )
        };
        assert!(nft_filters_input(&ruleset(
            "\t\tcounter packets 11 bytes 660 jump PVEFW-HOST-IN\n"
        )));
        assert!(!nft_filters_input(&ruleset("")));
    }

    /// Proxmox's nftables firewall (proxmox-firewall), `policy` being the
    /// last rule of `cluster-in`.
    #[test]
    fn proxmox_nftables() {
        let ruleset = |policy: &str| {
            format!(
                "table inet proxmox-firewall {{\n\
                 \tset v4-dc/management {{\n\t\ttype ipv4_addr\n\t\tflags interval\n\t}}\n\n\
                 \tchain do-reject {{\n\
                 \t\tmeta pkttype broadcast drop\n\
                 \t\tmeta l4proto tcp reject with tcp reset\n\t\tdrop\n\t}}\n\n\
                 \tchain default-in {{\n\
                 \t\tiifname \"lo\" accept\n\
                 \t\ttcp dport {{ 135, 139, 445 }} goto do-reject\n\
                 \t\tudp dport 1900 drop\n\t}}\n\n\
                 \tchain input {{\n\
                 \t\ttype filter hook input priority filter; policy accept;\n\
                 \t\tjump default-in\n\t\tjump host-in\n\t\tjump cluster-in\n\t}}\n\n\
                 \tchain host-in {{\n\t\ttcp dport 22 accept\n\t}}\n\n\
                 \tchain cluster-in {{\n\t\t{policy}\n\t}}\n}}\n"
            )
        };
        assert!(nft_filters_input(&ruleset("drop")));
        assert!(nft_filters_input(&ruleset("goto do-reject")));
        assert!(!nft_filters_input(&ruleset("accept")));
        // Off for the host: Proxmox deletes the whole table and keeps the
        // guests', which has no input hook.
        assert!(!nft_filters_input(
            "table bridge proxmox-firewall-guests {\n\tchain vm-in {\n\t\ttype filter hook postrouting priority filter; policy accept;\n\t\tdrop\n\t}\n}\n"
        ));
    }

    #[test]
    fn a_chain_that_drops_some_is_no_firewall() {
        // fail2ban refuses only who it banned.
        assert!(!iptables_filters_input(
            "*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd\n-A f2b-sshd -s 192.0.2.1/32 -j REJECT --reject-with icmp-port-unreachable\n-A f2b-sshd -j RETURN\nCOMMIT\n"
        ));
        // A chain of the same name in another table is another chain.
        assert!(!nft_filters_input(
            "table inet a {\n\tchain in {\n\t\ttype filter hook input priority filter; policy accept;\n\t\tjump rest\n\t}\n\tchain rest {\n\t}\n}\ntable inet b {\n\tchain rest {\n\t\tdrop\n\t}\n}\n"
        ));
    }
}
