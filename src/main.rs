//! hop — switch exit locations via sing-box.

mod api;
mod config;
mod names;
mod net;
mod rules;
mod state;
mod subscription;
mod units;
mod util;

use config::tag_of;
use names::{en, en_opt, find, flag_code, short};
use serde_json::{json, Value};
use state::{load_servers, read_servers, Rule, Server, State, SETTINGS};
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::{IsTerminal, Write};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};
use units::{is_active, notify, refresh_bar, systemctl, unit_active, unit_enabled};
use units::{KILLSWITCH_UNIT, UNIT, UPDATE_TIMER};
use util::{die, warn, TUN};

const HELP: &str = "\
hop — switch exit locations via sing-box.

hop                 pick a location interactively (fzf)
hop <N|query>       connect: number, country code (de), city or country name
hop fastest [query] connect to the fastest location (of a country/city)
hop ping [query]    latency of all locations (or of a country/city)
hop toggle          tunnel on/off (back to the last location)
hop off             everything direct (tun rules keep working)
hop stop            stop completely, rules and kill switch included
hop status          status and external IP
hop list            list locations
hop log             sing-box log

hop sub <url>       save subscription URL
hop update          fetch subscription and refresh locations
hop auto [on|off]   update subscription hourly in the background
hop boot [on|off]   start at login
hop killswitch [on|off|install]
                    block internet if the tunnel goes down

hop rule direct|tun|block [app|site|ip|set] <value> [location]
                    route an app/site/subnet/rule-set; type is guessed if omitted,
                    tun rules go via [location] or the main one
hop rule list       show rules
hop rule rm <N>     remove rule
hop preset [name]   ready-made rule bundles (ads, ru, ru-gov, ru-banks)
hop sets [search]   find geosite-*/geoip-* rule-sets (hop sets youtube)

hop config                  show settings
hop config <key> <value>    change a setting (lists: comma-separated)

examples: hop rule tun chrome oulu          Chrome via Oulu, even with hop off
          hop rule direct telegram-desktop
          hop rule direct example.com
          hop rule direct 192.0.2.0/24
          hop rule direct geosite-yandex    (or geoip-ru, or an .srs URL)
          hop config local_dns corp.lan,home.arpa";

// ---------- running sing-box ----------

/// Is the main route going through a location right now?
fn tunnel_on(state: &State) -> bool {
    state.tunnel && state.location.is_some()
}

fn needs_running(state: &State) -> bool {
    tunnel_on(state) || !state.tun_rules().is_empty() || state.killswitch
}

/// Set the selectors from the state. false: the running config has no such location.
fn select(state: &State) -> bool {
    let secret = state.secret();
    let timeout = Duration::from_secs(5);
    if !api::wait(secret, 5) {
        return false;
    }
    if let Some(location) = &state.location {
        let tag = tag_of(location);
        let known = api::call(secret, "GET", "/proxies/location", None, timeout)
            .ok()
            .and_then(|v| v["all"].as_array().map(|all| all.iter().any(|t| t == tag.as_str())))
            .unwrap_or(false);
        if !known || api::call(secret, "PUT", "/proxies/location", Some(&json!({"name": tag})), timeout).is_err() {
            return false;
        }
    }
    let main = if tunnel_on(state) { "location" } else { "direct" };
    api::call(secret, "PUT", "/proxies/main", Some(&json!({"name": main})), timeout).is_ok()
}

fn restart() {
    units::install_units();
    // a deliberate restart must not run into the start rate limit left by earlier ones
    systemctl(&["reset-failed", UNIT], false, false);
    systemctl(&["restart", UNIT], true, false);
    // rule-sets are downloaded at start; if that fails, sing-box exits
    std::thread::sleep(Duration::from_secs(1));
    if !is_active() {
        die(format!("sing-box failed to start:\n{}", units::journal_tail()));
    }
}

/// Bring sing-box in line with the state. When the config is unchanged, only the
/// selectors are switched: no restart, no dropped connections.
fn apply(state: &mut State, force: bool) {
    if !needs_running(state) {
        if is_active() {
            systemctl(&["stop", UNIT], true, false);
        }
        refresh_bar();
        return;
    }
    let changed = config::render(state, &load_servers());
    let check = Command::new(util::SING_BOX).arg("check").arg("-c").arg(util::config_file()).output();
    match check {
        Ok(out) if out.status.success() => {}
        Ok(out) => die(format!("config check failed:\n{}", String::from_utf8_lossy(&out.stderr))),
        Err(e) => die(format!("could not run {}: {e}", util::SING_BOX)),
    }
    if force || changed || !is_active() || !select(state) {
        restart(); // ExecStartPost sets the selectors
    }
    refresh_bar();
}

/// Measuring needs a running sing-box; if it was down, bring it up for the duration.
fn with_running<T>(state: &mut State, work: impl FnOnce(&mut State) -> T) -> T {
    let was_active = is_active();
    if !was_active {
        config::render(state, &load_servers());
        restart();
    }
    let result = work(state);
    if !was_active && !needs_running(state) {
        systemctl(&["stop", UNIT], true, false);
    }
    result
}

/// Measure a batch of locations; the results are remembered for lists and menus.
fn measure(state: &mut State, servers: &[&Server]) -> Vec<(String, Option<u64>)> {
    let secret = state.secret().to_string();
    let next = AtomicUsize::new(0);
    let delays = Mutex::new(vec![None; servers.len()]);
    std::thread::scope(|scope| {
        for _ in 0..servers.len().min(16) {
            scope.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::SeqCst);
                let Some(server) = servers.get(i) else { break };
                let ms = api::delay(&secret, &server.name, 3000);
                delays.lock().unwrap()[i] = ms;
            });
        }
    });
    let delays = delays.into_inner().unwrap();
    let result: Vec<(String, Option<u64>)> = servers.iter().map(|s| s.name.clone()).zip(delays).collect();
    for (name, ms) in &result {
        state.ping.insert(name.clone(), *ms);
    }
    state.save();
    result
}

fn fastest_of(result: &[(String, Option<u64>)]) -> Option<(&str, u64)> {
    result.iter().filter_map(|(name, ms)| ms.map(|ms| (name.as_str(), ms))).min_by_key(|(_, ms)| *ms)
}

// ---------- commands ----------

fn pick(query: &str, servers: &[Server]) -> Server {
    let hits = find(query, servers);
    if hits.is_empty() {
        die(format!("not found: {query}"));
    }
    if hits.len() > 1 {
        println!("several match, using the first:");
        for hit in &hits {
            println!("  {}", en(&hit.name));
        }
    }
    hits[0].clone()
}

fn connect(state: &mut State, name: &str) {
    state.location = Some(name.to_string());
    state.tunnel = true;
    state.save();
    apply(state, false);
    println!("→ {}", en(name));
}

fn cmd_connect(state: &mut State, query: &str) {
    let server = pick(query, &load_servers());
    connect(state, &server.name);
}

fn cmd_off(state: &mut State) {
    state.tunnel = false;
    state.save();
    apply(state, false);
    let rules = state.tun_rules();
    if rules.is_empty() {
        let note = if state.killswitch { " (kill switch on: only LAN works)" } else { "" };
        println!("disconnected{note}");
    } else {
        println!("main route direct, still through tunnel:");
        for rule in rules {
            println!("  {}", rules::describe(state, rule));
        }
    }
}

fn cmd_toggle(state: &mut State) {
    if state.tunnel && is_active() {
        cmd_off(state);
        notify("next-hop: off", "");
    } else if let Some(location) = state.location.clone() {
        connect(state, &location);
        notify("next-hop", &en(&location));
    } else {
        die("no location yet — run: hop <location>");
    }
}

fn set_killswitch(state: &mut State, on: bool) {
    state.killswitch = on;
    systemctl(&[if on { "start" } else { "stop" }, KILLSWITCH_UNIT], false, true);
}

fn cmd_stop(state: &mut State) {
    state.tunnel = false;
    if state.killswitch {
        set_killswitch(state, false);
    }
    state.save();
    systemctl(&["stop", UNIT], false, false);
    refresh_bar();
    println!("stopped (rules kept, start again with hop <location> or hop off)");
}

fn cmd_select(state: &mut State) {
    if !select(state) {
        warn("could not select location via API");
    }
    if state.killswitch && !unit_active(KILLSWITCH_UNIT, true) {
        set_killswitch(state, true);
    }
}

/// The network changed (or state.json was edited by hand): rebuild the config if running.
fn cmd_reload(state: &mut State) {
    if is_active() {
        apply(state, false);
    }
}

fn ping_line(state: &State, name: &str) -> String {
    let shown = match state.ping.get(name) {
        Some(Some(ms)) => format!("{ms:>5} ms"),
        Some(None) => "    dead".to_string(),
        None => String::new(),
    };
    format!("{:42} {shown}", en(name))
}

fn matching<'a>(query: &str, servers: &'a [Server]) -> Vec<&'a Server> {
    let hits = if query.is_empty() { servers.iter().collect() } else { find(query, servers) };
    if hits.is_empty() {
        die(format!("not found: {query}"));
    }
    hits
}

fn cmd_ping(state: &mut State, query: &str) {
    let servers = load_servers();
    let hits = matching(query, &servers);
    let mut result = with_running(state, |state| measure(state, &hits));
    result.sort_by_key(|(_, ms)| (ms.is_none(), ms.unwrap_or(0)));
    for (name, _) in &result {
        println!("{}", ping_line(state, name));
    }
}

fn cmd_fastest(state: &mut State, query: &str) {
    let servers = load_servers();
    let hits = matching(query, &servers);
    let result = with_running(state, |state| measure(state, &hits));
    let Some((best, ms)) = fastest_of(&result) else { die("no location answers") };
    println!("fastest: {ms} ms");
    connect(state, best);
}

/// Once a minute from the timer: if the current server is dead, move to a live one in the same country.
fn cmd_watch(state: &mut State) {
    if !(state.setting_bool("failover") && tunnel_on(state) && is_active()) {
        return;
    }
    let current = state.location.clone().unwrap_or_default();
    let secret = state.secret().to_string();
    if api::delay(&secret, &current, 3000).is_some() {
        return;
    }
    std::thread::sleep(Duration::from_secs(3));
    if api::delay(&secret, &current, 3000).is_some() {
        return;
    }
    let servers = load_servers();
    let others: Vec<&Server> = servers.iter().filter(|s| s.name != current).collect();
    let same: Vec<&Server> =
        others.iter().copied().filter(|s| flag_code(&s.name) == flag_code(&current)).collect();
    for group in [same, others] {
        let result = measure(state, &group);
        if let Some((best, _)) = fastest_of(&result) {
            connect(state, best);
            notify("next-hop: server is down", &format!("{} → {}", en(&current), en(best)));
            return;
        }
    }
    notify("next-hop: no server answers", "check your internet connection");
}

/// (key, label): the key is a location name or "off".
fn menu_entries(state: &State) -> Vec<(String, String)> {
    let on = state.tunnel && is_active();
    let current = if on { state.location.as_deref() } else { None };
    let mut entries = Vec::new();
    if on {
        entries.push(("off".to_string(), "⏻  off".to_string()));
    }
    for server in load_servers() {
        let mark = if Some(server.name.as_str()) == current { "● " } else { "  " };
        entries.push((server.name.clone(), format!("{mark}{}", ping_line(state, &server.name))));
    }
    entries
}

fn choose(state: &mut State, entries: &[(String, String)], program: &str, args: &[&str]) {
    let child = Command::new(program).args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn();
    let mut child = child.unwrap_or_else(|e| die(format!("could not run {program}: {e}")));
    let input = entries.iter().map(|(_, label)| label.as_str()).collect::<Vec<_>>().join("\n");
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(input.as_bytes());
    }
    let output = child.wait_with_output().unwrap_or_else(|e| die(format!("{program}: {e}")));
    let chosen = String::from_utf8_lossy(&output.stdout);
    let chosen = chosen.trim_end_matches('\n');
    match entries.iter().find(|(_, label)| label == chosen) {
        Some((key, _)) if key == "off" => cmd_off(state),
        Some((key, _)) => connect(state, key),
        None => {}
    }
}

fn on_path(program: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|paths| std::env::split_paths(&paths).any(|dir| dir.join(program).is_file()))
}

/// `hop` without arguments in a terminal: pick in fzf.
fn cmd_pick(state: &mut State) {
    if !on_path("fzf") {
        die("fzf is not installed; use hop <location>");
    }
    let entries = menu_entries(state);
    let args = ["--height=60%", "--reverse", "--no-sort", "--prompt=next-hop › ", "--header=Enter — connect"];
    choose(state, &entries, "fzf", &args);
}

/// The Waybar menu (rofi).
fn cmd_menu(state: &mut State) {
    let entries = menu_entries(state);
    choose(state, &entries, "rofi", &["-dmenu", "-i", "-p", "next-hop"]);
    if state.tunnel && is_active() {
        notify("next-hop", &en_opt(state.location.as_deref()));
    }
}

fn cmd_waybar(state: &State) {
    let active = is_active();
    let up = active && tunnel_on(state);
    let rules = if active { state.tun_rules() } else { Vec::new() };
    let location = state.location.as_deref().unwrap_or("");
    let (text, class) = if up {
        (format!("󰦝  {TUN}  {}", short(location)), "on")
    } else if !rules.is_empty() {
        (format!("󰦝  {TUN}  rules"), "rules")
    } else {
        (format!("󰦞  {TUN}  off"), "off")
    };
    let mut tip = vec![format!("{TUN}: {}", if up { en(location) } else { "off".to_string() })];
    tip.extend(rules.iter().map(|r| rules::describe(state, r)));
    if state.killswitch {
        tip.push("kill switch: on".to_string());
    }
    tip.push("\nLMB — choose location · RMB — on/off".to_string());
    println!("{}", json!({"text": text, "class": class, "tooltip": tip.join("\n")}));
}

/// For completions: country code, city and country of every location.
fn cmd_names() {
    let mut words = BTreeSet::new();
    for server in load_servers() {
        words.insert(flag_code(&server.name));
        let name = en(&server.name);
        words.extend(names::after_flag(&name).split(',').take(2).map(|p| p.trim().to_lowercase()));
    }
    for word in words.iter().filter(|w| !w.is_empty() && *w != "extra") {
        println!("{word}");
    }
}

fn on_off(on: bool) -> &'static str {
    if on {
        "on"
    } else {
        "off"
    }
}

fn cmd_status(state: &State) {
    let active = is_active();
    println!("service:    {}", if active { "active" } else { "inactive" });
    let location = if active && tunnel_on(state) { en_opt(state.location.as_deref()) } else { "off (direct)".into() };
    println!("location:   {location}");
    if active {
        for rule in state.tun_rules() {
            println!("rule:       {}", rules::describe(state, rule));
        }
    }
    println!(
        "killswitch: {} · boot: {} · auto-update: {} · failover: {}",
        on_off(state.killswitch),
        on_off(unit_enabled(UNIT)),
        on_off(unit_active(UPDATE_TIMER, false)),
        on_off(state.setting_bool("failover")),
    );
    let mut error = String::from("no answer");
    for url in ["https://ipwho.is/", "https://ifconfig.co/json", "https://ipinfo.io/json"] {
        let answer = api::http_get(url, "curl/8", 8)
            .and_then(|body| serde_json::from_slice::<Value>(&body).map_err(|e| e.to_string()));
        match answer {
            Ok(j) => {
                let field = |key: &str| j[key].as_str().unwrap_or("?").to_string();
                println!("IP:         {} ({}, {})", field("ip"), field("country"), field("city"));
                return;
            }
            Err(e) => error = e,
        }
    }
    println!("IP:         unknown ({error})");
}

fn cmd_list(state: &State) {
    let current = if state.tunnel && is_active() { state.location.as_deref() } else { None };
    for (i, server) in load_servers().iter().enumerate() {
        let mark = if Some(server.name.as_str()) == current { '*' } else { ' ' };
        println!("{mark}{:3}  {}", i + 1, ping_line(state, &server.name));
    }
}

fn cmd_sub(state: &mut State, url: &str) {
    state.url = Some(url.trim().to_string());
    state.save();
    println!("subscription saved, now run: hop update");
}

fn cmd_update(state: &mut State, quiet: bool) {
    let Some(url) = state.url.clone() else { die("no subscription URL — run: hop sub <url>") };
    let body = api::http_get(&url, "v2rayN/7.0", 20)
        .unwrap_or_else(|e| die(format!("could not fetch subscription: {e}")));
    let parsed = subscription::parse_subscription(&body);
    if parsed.is_empty() {
        die("no supported servers in subscription");
    }
    let old: HashMap<String, Value> =
        read_servers().unwrap_or_default().into_iter().map(|s| (s.name, s.outbound)).collect();
    let servers: Vec<Server> = parsed.into_iter().map(|(name, outbound)| Server { name, outbound }).collect();
    util::write_json(&util::servers_file(), &servers);
    let new: HashMap<&str, &Value> = servers.iter().map(|s| (s.name.as_str(), &s.outbound)).collect();

    let added = new.keys().filter(|n| !old.contains_key(**n)).count();
    let mut removed: Vec<&String> = old.keys().filter(|n| !new.contains_key(n.as_str())).collect();
    removed.sort();
    let changed = new
        .iter()
        .filter(|(n, ob)| old.get(**n).is_some_and(|o| subscription::essentials(o) != subscription::essentials(ob)))
        .count();
    println!("locations: {} (+{added} new, -{} removed, {changed} changed)", servers.len(), removed.len());
    if !quiet {
        cmd_list(state);
    }
    for name in &removed {
        println!("  removed: {}", en(name));
    }
    let used: BTreeSet<&str> =
        state.rules.iter().filter_map(|r| r.loc.as_deref()).chain(state.location.as_deref()).collect();
    for name in used.iter().filter(|n| !new.contains_key(**n)) {
        warn(format!("{} is gone from the subscription — pick another location", en(name)));
    }
    // a restart drops connections: only when the set of servers or their keys really changed;
    // regenerated SNI/short_id are picked up at the next restart
    if is_active() && (added > 0 || !removed.is_empty() || changed > 0) {
        apply(state, true);
        println!("locations changed, reconnected");
    }
}

fn cmd_auto(args: &[String]) {
    match args.first().map(String::as_str) {
        Some("on") if args.len() == 1 => {
            units::install_units();
            systemctl(&["enable", "--now", UPDATE_TIMER], true, false);
            println!("subscription will update hourly");
        }
        Some("off") if args.len() == 1 => {
            systemctl(&["disable", "--now", UPDATE_TIMER], false, false);
            println!("auto-update off");
        }
        None => println!("auto-update: {}", if unit_active(UPDATE_TIMER, false) { "on (hourly)" } else { "off" }),
        _ => die("usage: hop auto [on|off]"),
    }
}

fn cmd_boot(args: &[String]) {
    match args.first().map(String::as_str) {
        Some("on") if args.len() == 1 => {
            units::install_units();
            systemctl(&["enable", "-q", UNIT], true, false);
            println!("hop will start at login (with the last state)");
        }
        Some("off") if args.len() == 1 => {
            systemctl(&["disable", "-q", UNIT], true, false);
            println!("hop won't start at login");
        }
        None => println!("start at login: {}", on_off(unit_enabled(UNIT))),
        _ => die("usage: hop boot [on|off]"),
    }
}

fn cmd_killswitch(state: &mut State, args: &[String]) {
    match args.first().map(String::as_str) {
        Some("install") if args.len() == 1 => {
            let dir = util::killswitch_dir();
            let mut commands = Vec::new();
            for (name, dest, text) in units::killswitch_files() {
                let file = dir.join(name);
                let written = fs::create_dir_all(&dir).and_then(|_| fs::write(&file, text));
                if let Err(e) = written {
                    die(format!("could not write {}: {e}", file.display()));
                }
                commands.push(format!("sudo install -Dm644 {} {dest}", file.display()));
            }
            commands.push("sudo systemctl daemon-reload".to_string());
            println!("run once (needs root):\n  {}", commands.join(" && \\\n  "));
        }
        Some(arg @ ("on" | "off")) => {
            if !units::killswitch_installed() {
                die("not installed yet — run: hop killswitch install");
            }
            let on = arg == "on";
            if on {
                state.killswitch = true;
                state.save();
                apply(state, false); // the tunnel must be up before everything else is closed
            }
            set_killswitch(state, on);
            state.save();
            apply(state, false);
            println!("kill switch {}", if on { "on: no internet outside the tunnel" } else { "off" });
        }
        None => {
            let note = if units::killswitch_installed() { "" } else { " (not installed)" };
            println!("kill switch: {}{note}", on_off(unit_active(KILLSWITCH_UNIT, true)));
        }
        _ => die("usage: hop killswitch [on|off|install]"),
    }
}

fn cmd_rule(state: &mut State, args: &[String]) {
    let first = args.first().map(String::as_str);
    if matches!(first, None | Some("list" | "ls")) {
        if state.rules.is_empty() {
            println!("no rules");
        }
        for (i, rule) in state.rules.iter().enumerate() {
            println!("{:3}  {}", i + 1, rules::describe(state, rule));
        }
        let rest = if tunnel_on(state) {
            format!("tun → {}", en_opt(state.location.as_deref()))
        } else {
            "direct".to_string()
        };
        println!("  *  everything else{:10} {rest}", "");
        return;
    }

    if matches!(first, Some("rm" | "del")) {
        let index = args.get(1).filter(|_| args.len() == 2).and_then(|n| n.parse::<usize>().ok());
        let Some(index) = index.filter(|i| (1..=state.rules.len()).contains(i)) else {
            die("usage: hop rule rm <N> (see hop rule list)")
        };
        let rule = state.rules.remove(index - 1);
        println!("removed: {}", rules::describe(state, &rule));
    } else {
        let action = first.unwrap_or_default();
        if !rules::ACTIONS.contains(&action) || args.len() < 2 {
            die("usage: hop rule direct|tun|block [app|site|ip|set] <value> [location]");
        }
        let mut rest = &args[1..];
        let mut kind = None;
        if rules::KINDS.contains(&rest[0].as_str()) && rest.len() > 1 {
            kind = Some(rest[0].as_str());
            rest = &rest[1..];
        }
        let location = rest[1..].join(" ");
        let kind = kind.unwrap_or_else(|| rules::guess_kind(&rest[0]));
        let value = rules::normalize(kind, &rest[0]).unwrap_or_else(|e| die(e));
        let mut rule = Rule { action: action.to_string(), kind: kind.to_string(), value, loc: None };
        if !location.is_empty() {
            if action != "tun" {
                die("a location only makes sense for tun rules");
            }
            rule.loc = Some(pick(&location, &load_servers()).name);
        } else if action == "tun" && state.location.is_none() {
            die("no main location yet — add one: hop rule tun ... <location>");
        }
        println!("added: {}", rules::describe(state, &rule));
        rules::add(state, rule);
    }
    state.save();
    apply(state, false);
}

fn cmd_preset(state: &mut State, args: &[String]) {
    let Some(name) = args.first() else {
        for (name, _, help) in rules::PRESETS {
            println!("{name:9} {help}");
        }
        println!("\nadd with: hop preset <name>; remove with hop rule rm");
        return;
    };
    let Some((_, bundle, _)) = rules::PRESETS.iter().find(|(n, _, _)| n == name) else {
        let known: Vec<&str> = rules::PRESETS.iter().map(|(n, _, _)| *n).collect();
        die(format!("unknown preset; one of: {}", known.join(", ")))
    };
    for (action, value) in *bundle {
        let rule = Rule { action: action.to_string(), kind: "set".into(), value: value.to_string(), loc: None };
        println!("added: {}", rules::describe(state, &rule));
        rules::add(state, rule);
    }
    state.save();
    apply(state, false);
}

/// Names of all geosite-*/geoip-* rule-sets (cached for a day, listed from GitHub).
fn available_sets() -> Vec<String> {
    let cache = util::sets_cache();
    let cached = || -> Option<Vec<String>> { serde_json::from_str(&fs::read_to_string(&cache).ok()?).ok() };
    let age = fs::metadata(&cache).and_then(|m| m.modified()).ok().and_then(|t| SystemTime::now().duration_since(t).ok());
    if age.is_some_and(|age| age < Duration::from_secs(86400)) {
        if let Some(names) = cached() {
            return names;
        }
    }
    let mut names = Vec::new();
    for repo in ["sing-geosite", "sing-geoip"] {
        let url = format!("https://api.github.com/repos/SagerNet/{repo}/git/trees/rule-set");
        let tree = api::http_get(&url, "hop", 15)
            .and_then(|body| serde_json::from_slice::<Value>(&body).map_err(|e| e.to_string()));
        let tree = match tree {
            Ok(tree) => tree,
            Err(e) => return cached().unwrap_or_else(|| die(format!("could not fetch rule-set list: {e}"))),
        };
        let paths = tree["tree"].as_array().cloned().unwrap_or_default();
        names.extend(paths.iter().filter_map(|t| t["path"].as_str()?.strip_suffix(".srs").map(String::from)));
    }
    util::write_json(&cache, &names);
    names
}

fn cmd_sets(query: &str) {
    let names = available_sets();
    let q = query.to_lowercase().replace(' ', "-");
    let mut hits: Vec<&String> = names.iter().filter(|n| n.contains(&q)).collect();
    // "@" marks a variant of a set (@cn, @!cn): usually not what one wants
    if hits.iter().any(|n| !n.contains('@')) {
        hits.retain(|n| !n.contains('@'));
    }
    for name in hits.iter().take(60) {
        println!("{name}");
    }
    if hits.len() > 60 {
        println!("... and {} more, narrow the search", hits.len() - 60);
    }
    if hits.is_empty() {
        die(format!("nothing found for '{query}'"));
    }
    if !q.is_empty() {
        println!("\nuse: hop rule direct|tun|block {}", hits[0]);
    }
}

fn cmd_config(state: &mut State, args: &[String]) {
    if args.is_empty() {
        for (key, help) in SETTINGS {
            let shown = match state.setting(key) {
                Value::Array(_) => state.setting_list(key).join(","),
                other => other.to_string(),
            };
            println!("{key:11} {shown:28} {help}");
        }
        println!("\nfile: {}", util::state_file().display());
        return;
    }
    if args.len() != 2 || !SETTINGS.iter().any(|(key, _)| *key == args[0]) {
        let keys: Vec<&str> = SETTINGS.iter().map(|(key, _)| *key).collect();
        die(format!("usage: hop config <{}> <value>", keys.join("|")));
    }
    let (key, raw) = (&args[0], &args[1]);
    let value = match state::default_setting(key) {
        Value::Bool(_) => {
            if !["on", "off", "true", "false"].contains(&raw.as_str()) {
                die(format!("{key}: use on or off"));
            }
            json!(raw == "on" || raw == "true")
        }
        Value::Array(_) => json!(raw.split(',').map(str::trim).filter(|v| !v.is_empty()).collect::<Vec<_>>()),
        _ => json!(raw),
    };
    state.settings.insert(key.clone(), value);
    state.save();
    println!("{key} = {raw}");
    if is_active() {
        apply(state, false);
    }
}

/// Timers and manual commands must not change the state at the same time.
fn lock() -> fs::File {
    let path = util::lock_file();
    let open = fs::create_dir_all(util::dir()).and_then(|_| fs::File::create(&path));
    let file = open.unwrap_or_else(|e| die(format!("could not open {}: {e}", path.display())));
    if let Err(e) = file.lock() {
        die(format!("could not lock {}: {e}", path.display()));
    }
    file
}

extern "C" {
    fn signal(signum: i32, handler: usize) -> usize;
}

fn main() {
    // die quietly when the reader goes away (`hop list | head`) instead of panicking: SIGPIPE -> SIG_DFL
    unsafe { signal(13, 0) };
    let args: Vec<String> = std::env::args().skip(1).collect();
    let rest: &[String] = args.get(1..).unwrap_or_default();
    let query = rest.join(" ");
    let command = args.first().map(String::as_str);

    if command.map_or(!std::io::stdout().is_terminal(), |c| matches!(c, "-h" | "--help" | "help")) {
        println!("{HELP}");
        return;
    }
    // read-only commands, and those run by `systemctl restart` from inside a locked hop: no lock
    match command {
        Some("log") => {
            let error = Command::new("journalctl").args(["--user", "-u", UNIT, "-n", "50", "-f"]).exec();
            die(format!("could not run journalctl: {error}"));
        }
        Some("render") => {
            config::render(&mut State::load(), &load_servers());
            return;
        }
        Some("select") => return cmd_select(&mut State::load()),
        Some("waybar") => return cmd_waybar(&State::load()),
        Some("names") => return cmd_names(),
        Some("status") => return cmd_status(&State::load()),
        Some("list" | "ls") => return cmd_list(&State::load()),
        Some("sets") => return cmd_sets(&query),
        _ => {}
    }

    let _lock = lock();
    let state = &mut State::load();
    match command {
        None => cmd_pick(state),
        Some("off") => cmd_off(state),
        Some("stop") => cmd_stop(state),
        Some("toggle") => cmd_toggle(state),
        Some("reload") => cmd_reload(state),
        Some("watch") => cmd_watch(state),
        Some("menu") => cmd_menu(state),
        Some("ping") => cmd_ping(state, &query),
        Some("fastest") => cmd_fastest(state, &query),
        Some("update") => cmd_update(state, rest.iter().any(|a| a == "--quiet")),
        Some("auto") => cmd_auto(rest),
        Some("boot") => cmd_boot(rest),
        Some("killswitch") => cmd_killswitch(state, rest),
        Some("rule") => cmd_rule(state, rest),
        Some("preset") => cmd_preset(state, rest),
        Some("config") => cmd_config(state, rest),
        Some("sub") if args.len() == 2 => cmd_sub(state, &args[1]),
        Some(_) => cmd_connect(state, &args.join(" ")),
    }
}
