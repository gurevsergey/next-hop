# fish completions for hop
complete -c hop -f

set -l cmds off stop toggle status list ls log ping fastest sub update auto boot killswitch rule preset sets config help

function __hop_locations
    hop names 2>/dev/null
end

# полные имена запущенных программ (ps обрезает их до 15 символов, а sing-box сверяет полное)
function __hop_apps
    for exe in /proc/*/exe
        path basename (readlink $exe 2>/dev/null)
    end | sort -u
end

# первое слово: команда или локация
complete -c hop -n "not __fish_seen_subcommand_from $cmds; and test (count (commandline -opc)) -eq 1" -a "(__hop_locations)" -d location
complete -c hop -n "test (count (commandline -opc)) -eq 1" -a off -d "everything direct (tun rules keep working)"
complete -c hop -n "test (count (commandline -opc)) -eq 1" -a stop -d "stop everything"
complete -c hop -n "test (count (commandline -opc)) -eq 1" -a toggle -d "tunnel on/off"
complete -c hop -n "test (count (commandline -opc)) -eq 1" -a status -d "status and external IP"
complete -c hop -n "test (count (commandline -opc)) -eq 1" -a list -d "list locations"
complete -c hop -n "test (count (commandline -opc)) -eq 1" -a log -d "sing-box log"
complete -c hop -n "test (count (commandline -opc)) -eq 1" -a ping -d "latency of locations"
complete -c hop -n "test (count (commandline -opc)) -eq 1" -a fastest -d "connect to the fastest"
complete -c hop -n "test (count (commandline -opc)) -eq 1" -a sub -d "save subscription URL"
complete -c hop -n "test (count (commandline -opc)) -eq 1" -a update -d "update subscription"
complete -c hop -n "test (count (commandline -opc)) -eq 1" -a auto -d "hourly subscription update"
complete -c hop -n "test (count (commandline -opc)) -eq 1" -a boot -d "start at login"
complete -c hop -n "test (count (commandline -opc)) -eq 1" -a killswitch -d "block traffic outside the tunnel"
complete -c hop -n "test (count (commandline -opc)) -eq 1" -a rule -d "routing rules"
complete -c hop -n "test (count (commandline -opc)) -eq 1" -a preset -d "ready-made rule bundles"
complete -c hop -n "test (count (commandline -opc)) -eq 1" -a sets -d "find geosite/geoip rule-sets"
complete -c hop -n "test (count (commandline -opc)) -eq 1" -a config -d settings

# ping/fastest <локация>
complete -c hop -n "__fish_seen_subcommand_from ping fastest" -a "(__hop_locations)"
complete -c hop -n "__fish_seen_subcommand_from auto boot" -a "on off"
complete -c hop -n "__fish_seen_subcommand_from killswitch" -a "on off install"
complete -c hop -n "__fish_seen_subcommand_from preset" -a "ads ru ru-gov ru-banks"
complete -c hop -n "__fish_seen_subcommand_from config; and test (count (commandline -opc)) -eq 2" -a "local_dns remote_dns ipv6 failover log"

# rule direct|tun|block [app|site|ip|set] <value> [location]
complete -c hop -n "__fish_seen_subcommand_from rule; and test (count (commandline -opc)) -eq 2" -a "direct tun block list rm"
complete -c hop -n "__fish_seen_subcommand_from rule; and __fish_seen_subcommand_from direct tun block; and test (count (commandline -opc)) -eq 3" -a "app site ip set"
complete -c hop -n "__fish_seen_subcommand_from rule; and __fish_seen_subcommand_from app; and test (count (commandline -opc)) -eq 4" -a "(__hop_apps)" -d app
# все наборы — из кэша hop sets (обновляется раз в сутки)
function __hop_sets
    test -f ~/.config/hop/sets.json; and string match -r '"(geo[^"@]+)"' -g < ~/.config/hop/sets.json
end
complete -c hop -n "__fish_seen_subcommand_from rule; and __fish_seen_subcommand_from set" -a "(__hop_sets)"
complete -c hop -n "__fish_seen_subcommand_from rule; and __fish_seen_subcommand_from direct tun block; and test (count (commandline -opc)) -eq 3" -a "(__hop_sets)"
complete -c hop -n "__fish_seen_subcommand_from rule; and __fish_seen_subcommand_from tun; and test (count (commandline -opc)) -ge 4" -a "(__hop_locations)" -d location
